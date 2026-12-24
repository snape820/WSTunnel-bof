#!/usr/bin/env python3
"""
wst_ref_server.py -- a small stand-in for erebe/wstunnel's server, for tests.

    python test/wst_ref_server.py [--port 8080] [--tls] [--auth USER:PASS] ...

It speaks the WebSocket transport of wstunnel 10.x/11.x as the BOF expects to
find it, modelled on the upstream source (wstunnel/src/tunnel/server/*.rs):

  * GET /<prefix>/events, upgrade to WebSocket. The request is described by an
    HS256 token in `sec-websocket-protocol: v1, authorization.bearer.<jwt>`;
    its signature is not checked, exactly like upstream (insecure_decode).
  * Every refusal is "HTTP/1.1 400 Bad Request" with body "Invalid request".
  * The 101 carries `sec-websocket-protocol: v1`, and for the reverse SOCKS5
    and HTTP-proxy tunnels a `cookie: <jwt>` header naming the visitor's
    destination (utils.rs inject_cookie).
  * Tcp / Udp: the server connects to the destination and pipes.
  * ReverseTcp / ReverseUdp / ReverseSocks5 / ReverseHttpProxy: the server
    listens where the token says, holds the upgrade request open until
    something connects to that listener, then answers 101.
  * The SOCKS5 and HTTP-proxy handshakes with the visitor are done here.
    SOCKS5 success is 127.0.0.1:0; the HTTP proxy answers 200 to CONNECT,
    407 with `Basic realm="wstunnel"` when credentials are wanted, and
    forwards plain requests untouched.
  * One binary frame is one datagram; a TCP stream is an arbitrary sequence
    of binary frames. Pings are answered, and the server pings on its own.

Everything observable is appended to RefServer.events for the tests to assert
on. This is a test double, not a server: single tenant, state in memory.
"""
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import shutil
import socket
import ssl
import struct
import tempfile
import time

log = logging.getLogger("wst_ref")

WS_TEXT, WS_BINARY, WS_CLOSE, WS_PING, WS_PONG = 1, 2, 8, 9, 10
DATA_OPS = (0, WS_TEXT, WS_BINARY)      # continuation included
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
HANDSHAKE_TIMEOUT = 10.0
PROTOCOLS = {"Tcp": "tcp", "Udp": "udp", "ReverseUdp": "reverse_udp",
             "ReverseSocks5": "reverse_socks5", "ReverseHttpProxy": "reverse_http"}


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwt_encode(claims: dict, secret: bytes) -> str:
    head = b64u(b'{"typ":"JWT","alg":"HS256"}')
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    return f"{head}.{body}.{b64u(hmac.new(secret, f'{head}.{body}'.encode(), hashlib.sha256).digest())}"


def jwt_decode(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT")
    return json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))


def parse_protocol(p):
    """serde's encoding of LocalProtocol -> (kind, options)."""
    if p == "ReverseTcp":
        return "reverse_tcp", {}
    if not isinstance(p, dict) or len(p) != 1:
        raise ValueError(f"not a LocalProtocol: {p!r}")
    (name, opts), = p.items()
    if name not in PROTOCOLS:
        raise ValueError(f"unknown LocalProtocol: {name}")
    return PROTOCOLS[name], dict(opts or {})


def duration_secs(value, default):
    """serde's Duration {"secs":..,"nanos":..}, or null for the default."""
    if value is None:
        return default
    return float(value.get("secs", 0)) + float(value.get("nanos", 0)) / 1e9


def host_text(host: str) -> str:
    """The way url::Host displays: IPv6 in brackets."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def bare_host(host: str) -> str:
    return host[1:-1] if host.startswith("[") else host


def socks_addr_text(atyp: int, host: str) -> bytes:
    """The address field of a SOCKS5 reply or datagram header."""
    if atyp == 3:
        raw = host.encode()
        return bytes([3, len(raw)]) + raw
    if atyp == 4:
        return bytes([4]) + socket.inet_pton(socket.AF_INET6, host)
    return bytes([1]) + socket.inet_pton(socket.AF_INET, host)


def ws_frame(op: int, payload: bytes) -> bytes:
    n = len(payload)
    first = bytes([0x80 | op])
    if n < 126:
        return first + bytes([n]) + payload
    if n < 65536:
        return first + b"\x7e" + struct.pack("!H", n) + payload
    return first + b"\x7f" + struct.pack("!Q", n) + payload


async def read_frame(reader: asyncio.StreamReader):
    """Returns (fin, opcode, payload, masked), or None at end of stream."""
    try:
        h = await reader.readexactly(2)
        masked = bool(h[1] & 0x80)
        n = h[1] & 0x7F
        if n == 126:
            n = struct.unpack("!H", await reader.readexactly(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", await reader.readexactly(8))[0]
        if n > 64 << 20:
            raise ValueError("frame too large")
        key = await reader.readexactly(4) if masked else None
        payload = await reader.readexactly(n)
    except (asyncio.IncompleteReadError, ConnectionError):
        return None
    if key:
        payload = bytes(c ^ key[i & 3] for i, c in enumerate(payload))
    return bool(h[0] & 0x80), h[0] & 0x0F, payload, masked


def make_cert(directory: str):
    """A self-signed certificate for 127.0.0.1 and localhost, as PEM files."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wstunnel test server")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")), x509.DNSName("localhost"),
                 x509.DNSName("wt.test")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = os.path.join(directory, "server.pem"), os.path.join(directory, "server.key")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cert_path, key_path


def make_chain(directory: str, expired: bool = False):
    """A server certificate under a test CA, the shape of one bought from a public CA:
    a root CA signs an intermediate CA, which signs the server certificate for 127.0.0.1.
    For the tests of --tls-verify-certificate, which need a certificate that should pass
    and roots the system does not hold.

    Writes server.pem (the server certificate and the intermediate, what a server sends),
    server.key, root.der (the root CA, to hand the test loader) and unrelated-root.der
    (a root that signed nothing here). Returns their paths: cert, key, root, unrelated."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)

    def pem_file(name, *items):
        with open(os.path.join(directory, name), "wb") as f:
            for item in items:
                if isinstance(item, x509.Certificate):
                    f.write(item.public_bytes(serialization.Encoding.PEM))
                else:
                    f.write(item.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))

    def der_file(name, cert):
        with open(os.path.join(directory, name), "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.DER))

    def ca(common_name, issuer=None, issuer_key=None):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer.subject if issuer else name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                             crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                .sign(issuer_key or key, hashes.SHA256()))
        return cert, key

    root, root_key = ca("wstunnel test root")
    unrelated, _ = ca("wstunnel unrelated root")
    intermediate, intermediate_key = ca("wstunnel test intermediate", root, root_key)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wstunnel test server")])
    end = now - datetime.timedelta(days=1) if expired else now + datetime.timedelta(days=30)
    server = (x509.CertificateBuilder().subject_name(name).issuer_name(intermediate.subject)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=2)).not_valid_after(end)
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), critical=False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .sign(intermediate_key, hashes.SHA256()))

    pem_file("server.pem", server, intermediate)
    pem_file("server.key", key)
    der_file("root.der", root)
    der_file("unrelated-root.der", unrelated)
    paths = [os.path.join(directory, n) for n in ("server.pem", "server.key", "root.der", "unrelated-root.der")]
    return tuple(paths)


class Request:
    def __init__(self, head: bytes):
        lines = head.decode("latin-1").split("\r\n")
        self.method, self.target, _version = lines[0].split(" ", 2)
        self.headers = []                     # (name, value) in wire order
        for line in lines[1:]:
            if not line:
                break
            name, _sep, value = line.partition(":")
            self.headers.append((name, value.strip()))
        self.raw = head
        self.jwt = None

    def header(self, name):
        for n, v in self.headers:
            if n.lower() == name.lower():
                return v
        return None


class Tunnel:
    """One upgraded WebSocket and what it carries."""

    def __init__(self, server, conn, reader, writer, claims, kind):
        self.server, self.conn, self.claims, self.kind = server, conn, claims, kind
        self.reader, self.writer = reader, writer
        self.wlock = asyncio.Lock()
        self.ingress = asyncio.Queue()        # datagrams waiting to become frames
        self.c2s = self.s2c = 0               # payload bytes client->server, server->client
        self.frames_in = self.frames_out = self.masked_in = self.unmasked_in = 0
        self.pings_in = self.pongs_in = self.pings_out = 0
        self.close_in = self.close_out = None
        self.close_sent = False
        self.opened = time.monotonic()
        self.done = asyncio.Event()
        self.recorded = False
        self.tasks = set()

    async def write_frame(self, op, payload=b""):
        async with self.wlock:
            self.writer.write(ws_frame(op, payload))
            await self.writer.drain()
        self.frames_out += 1

    async def read_frame(self):
        """Next frame, with control frames answered. None at end of stream."""
        fr = await read_frame(self.reader)
        if fr is None:
            return None
        fin, op, payload, masked = fr
        self.frames_in += 1
        if op in DATA_OPS:
            self.c2s += len(payload)
            self.masked_in += masked
            self.unmasked_in += not masked
        elif op == WS_PING:
            self.pings_in += 1
            await self.write_frame(WS_PONG, payload)
        elif op == WS_PONG:
            self.pongs_in += 1
        elif op == WS_CLOSE:
            self.close_in = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
            await self.send_close(self.close_in if self.close_in is not None else 1000)
        return fr

    async def send_close(self, code=1000):
        if self.close_sent:
            return
        self.close_sent, self.close_out = True, code
        try:
            await self.write_frame(WS_CLOSE, struct.pack("!H", code))
        except (ConnectionError, RuntimeError):
            pass

    async def finish(self, why):
        if self.recorded:
            return
        self.recorded = True
        self.done.set()
        for t in self.tasks:
            t.cancel()
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except (ConnectionError, RuntimeError):
            pass
        self.server.event("tunnel_end", conn=self.conn, proto=self.kind, why=why, c2s=self.c2s, s2c=self.s2c,
                          frames_in=self.frames_in, frames_out=self.frames_out, masked_in=self.masked_in,
                          unmasked_in=self.unmasked_in, pings_in=self.pings_in, pongs_in=self.pongs_in,
                          pings_out=self.pings_out, close_in=self.close_in, close_out=self.close_out,
                          secs=round(time.monotonic() - self.opened, 3))


class Visitor:
    """One connection to a reverse listener, until the client picks it up."""

    def __init__(self, kind, dest=None, reader=None, writer=None, sock=None, addr=None):
        self.kind, self.dest = kind, dest
        self.reader, self.writer, self.sock, self.addr = reader, writer, sock, addr
        self.resolved = None                  # (ip, port) the datagrams go to, for SOCKS UDP
        self.ingress = asyncio.Queue()
        self.ready = asyncio.Event()
        self.tun = None

    async def run(self, tun, idle):
        if self.kind == "tcp":
            await tun.server.pipe_tcp(tun, self.reader, self.writer)
        else:
            await tun.server.pipe_udp_visitor(tun, self, idle)


class Pending:
    """An upgrade request held open until a visitor turns up."""

    def __init__(self, conn, reader, writer, req, claims, kind):
        self.conn, self.reader, self.writer, self.req, self.claims, self.kind = conn, reader, writer, req, claims, kind
        self.taken = asyncio.Event()            # a visitor has this request now
        self.done = asyncio.Event()             # ... and the tunnel it carried has ended


class ReverseListener:
    """What the server binds for a reverse tunnel. One pending upgrade request
    serves one visitor; the client sends a new request after each one."""

    def __init__(self, server, kind, host, port, opts):
        self.server, self.kind, self.opts = server, kind, opts
        self.bind = (bare_host(host) or "0.0.0.0", port)
        self.idle = self.server.udp_idle(opts.get("timeout"), None)
        self.awaiters, self.visitors, self.udp_sessions = [], [], {}
        self.server_side, self.tasks = [], set()
        self.ctl_conns = 0

    async def start(self):
        host, port = self.bind
        if self.kind != "reverse_udp":
            srv = await asyncio.start_server(self.on_tcp, host, port)
            self.server_side.append(srv)
            self.server.event("listen", listener=self.kind, bind=[host, port])
        if self.kind != "reverse_tcp" and self.kind != "reverse_http":
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_DGRAM)
            try:
                sock.bind((host, port))
            except OSError as e:
                # the tcp side is up; report it instead of dropping the awaiter. The
                # tests pick ports that bind for both protocols, so this is a failure
                sock.close()
                self.server.event("listen_failed", listener=self.kind + "_udp", bind=[host, port], why=str(e))
                return
            sock.setblocking(False)
            self.server_side.append(sock)
            self.tasks.add(self.server.spawn(self.udp_receive_loop(sock)))
            self.server.event("listen", listener=self.kind + "_udp", bind=[host, port])

    async def close(self):
        for s in self.server_side:
            s.close()
        for t in self.tasks:
            t.cancel()

    # ---------------------------------------------------------- pairing

    def submit(self, pending):
        self.awaiters.append(pending)
        self.pair()

    def pair(self):
        while self.awaiters and self.visitors:
            pending, visitor = self.awaiters.pop(0), self.visitors.pop(0)
            pending.taken.set()                  # before serve() runs: nobody else may touch the socket
            self.tasks.add(self.server.spawn(self.serve(pending, visitor)))

    async def claimed(self, visitor):
        """Lets a visitor wait for the client to take it."""
        self.visitors.append(visitor)
        self.pair()
        try:
            await asyncio.wait_for(visitor.ready.wait(), HANDSHAKE_TIMEOUT * 6)
        except asyncio.TimeoutError:
            self.server.event("visitor_unclaimed", listener=self.kind, proto=visitor.kind)
            return False
        return True

    async def serve(self, pending, visitor):
        """The 101 goes out only once there is somebody on the line."""
        cookie = None
        proto = None
        if self.kind in ("reverse_socks5", "reverse_http"):
            # inject_cookie(): the far side learns the visitor's destination from here
            proto = {"Udp": {"timeout": self.opts.get("timeout")}} if visitor.kind == "udp" else {"Tcp": {"proxy_protocol": False}}
            cookie = jwt_encode({"id": "00000000-0000-0000-0000-000000000000", "p": proto,
                                 "r": host_text(visitor.dest[0]), "rp": visitor.dest[1]}, self.server.secret)
        try:
            await self.server.accept(pending, cookie)
        except (ConnectionError, RuntimeError):
            # the client went away while it was waiting: the visitor waits for the next request
            self.server.event("awaiter_dead", conn=pending.conn, listener=self.kind)
            self.visitors.insert(0, visitor)
            self.pair()
            return
        tun = Tunnel(self.server, pending.conn, pending.reader, pending.writer, pending.claims, self.kind)
        visitor.tun = tun
        self.server.event("pair", conn=pending.conn, listener=self.kind, proto=visitor.kind, dest=visitor.dest,
                          idle=self.idle, cookie_p=proto if cookie else None)
        self.server.start_pings(tun)
        visitor.ready.set()
        try:
            await visitor.run(tun, self.idle)
        finally:
            await tun.finish("visitor done")
            pending.done.set()

    # ------------------------------------------------------ tcp visitors

    async def on_tcp(self, reader, writer):
        peer = writer.get_extra_info("peername")
        if self.kind == "reverse_tcp":
            self.server.event("visitor", listener=self.kind, proto="tcp", peer=peer)
            await self.claimed(Visitor("tcp", reader=reader, writer=writer))
        elif self.kind == "reverse_http":
            await self.on_http(reader, writer, peer)
        else:
            await self.on_socks(reader, writer, peer)

    async def on_http(self, reader, writer, peer):
        head = await self.server.read_http_head(reader)
        if head is None:
            writer.close()
            return
        req = Request(head)
        want = self.opts.get("credentials")
        if req.method != "CONNECT":
            # upstream serves only CONNECT; a plain request names its target in absolute form
            try:
                dest = dest_of_absolute(req.target)
            except ValueError:
                writer.close()
                return
            self.server.event("visitor", listener=self.kind, proto="http", method=req.method, dest=dest, peer=peer)
            await self.claimed(Visitor("tcp", dest, reader, writer))
            return
        given = req.header("proxy-authorization")
        if want is not None:
            token = base64.b64encode(f"{want[0]}:{want[1]}".encode()).decode()
            if given is None or given.removeprefix("Basic ") != token:
                self.server.event("proxy_auth_failed", proto="http", peer=peer)
                writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="wstunnel"\r\n'
                             b"content-length: 0\r\n\r\n")
                await writer.drain()
                writer.close()
                return
        dest = dest_of_authority(req.target, 443)
        self.server.event("visitor", listener=self.kind, proto="http", method="CONNECT", dest=dest, peer=peer)
        await self.claimed(Visitor("tcp", dest, reader, writer))
        if not writer.is_closing():
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            await writer.drain()

    async def on_socks(self, reader, writer, peer):
        creds = self.opts.get("credentials")
        try:
            _ver, nmethods = await asyncio.wait_for(reader.readexactly(2), HANDSHAKE_TIMEOUT)
            methods = await reader.readexactly(nmethods)
            if creds is not None:
                if 2 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    raise ConnectionError("no acceptable authentication method")
                writer.write(b"\x05\x02")
                await writer.drain()
                _ver, ulen = await reader.readexactly(2)
                user = await reader.readexactly(ulen)
                plen = (await reader.readexactly(1))[0]
                password = await reader.readexactly(plen)
                ok = (user.decode(), password.decode()) == tuple(creds)
                writer.write(b"\x01\x00" if ok else b"\x01\x01")
                await writer.drain()
                if not ok:
                    self.server.event("proxy_auth_failed", proto="socks5", peer=peer)
                    raise ConnectionError("bad username or password")
            else:
                writer.write(b"\x05\x00")
                await writer.drain()
            _ver, cmd, _rsv, atyp = await reader.readexactly(4)
            host, port = await read_socks_addr(reader, atyp)
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError):
            writer.close()
            return
        if cmd == 3:
            # UDP ASSOCIATE: fast-socks5 answers with the address the relay is bound to,
            # which here is the listener's own address and port
            ip = self.bind[0] if self.bind[0] not in ("0.0.0.0", "::") else ("127.0.0.1" if self.bind[0] == "0.0.0.0" else "::1")
            try:
                field = socks_addr_text(4 if ":" in ip else 1, ip)
            except OSError:
                field = bytes([1, 0, 0, 0, 0])
            writer.write(b"\x05\x00\x00" + field + struct.pack("!H", self.bind[1]))
            await writer.drain()
            self.ctl_conns += 1
            self.server.event("socks5_udp_associate", peer=peer, relay=[ip, self.bind[1]])
            try:
                while await reader.read(1):
                    pass
            except ConnectionError:
                pass
            finally:
                self.ctl_conns -= 1
                writer.close()
            return
        if cmd != 1:
            writer.write(b"\x05\x07\x00\x01" + bytes(6))
            await writer.drain()
            writer.close()
            return
        self.server.event("visitor", listener=self.kind, proto="socks5", dest=(host, port), peer=peer)
        await self.claimed(Visitor("tcp", (host, port), reader, writer))
        # The real connection happens on the far side: success is acknowledged
        # as soon as a client has taken the visitor.
        if not writer.is_closing():
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()

    # ------------------------------------------------------ udp visitors

    async def udp_receive_loop(self, sock):
        """One receive loop per socket, so sessions cannot steal each other's
        datagrams. Each new source (reverse udp) or destination (SOCKS UDP)
        is a visitor."""
        loop = asyncio.get_running_loop()
        while True:
            try:
                data, src = await loop.sock_recvfrom(sock, 65535)
            except (ConnectionError, OSError):
                return
            key, payload, dest = src, data, None
            if self.kind == "reverse_socks5":
                target = next((v for v in self.udp_sessions.values() if v.resolved == src), None)
                if target is not None:
                    target.ingress.put_nowait(data)      # a reply from a destination
                    continue
                try:
                    payload, dest = parse_socks_datagram(data)
                except ValueError:
                    continue
                key = (src, dest)
                if key not in self.udp_sessions:
                    self.server.event("visitor", listener=self.kind, proto="udp", dest=dest, peer=src)
            elif key not in self.udp_sessions:
                self.server.event("visitor", listener=self.kind, proto="udp", peer=src)
            session = self.udp_sessions.get(key)
            if session is None:
                visitor = Visitor("udp", dest, sock=sock, addr=src)
                session = self.udp_sessions[key] = visitor
                visitor.ingress.put_nowait(payload)     # before the task runs: order is kept
                self.tasks.add(self.server.spawn(self.udp_session(visitor, key)))
            else:
                visitor.ingress.put_nowait(payload)

    async def udp_session(self, visitor, key):
        """One client address (and, for SOCKS, one destination) keeps its tunnel
        for as long as it lives; datagrams keep arriving on visitor.ingress."""
        try:
            if await self.claimed(visitor):
                await visitor.tun.done.wait()
        finally:
            self.udp_sessions.pop(key, None)


def parse_socks_datagram(data: bytes):
    """RFC 1928 section 7: RSV FRAG ATYP DST.ADDR DST.PORT DATA."""
    if len(data) < 4 or data[:3] != b"\x00\x00\x00" or data[3] not in (1, 3, 4):
        raise ValueError("not a SOCKS5 datagram")
    atyp, off = data[3], 4
    if atyp == 1:
        host, off = socket.inet_ntop(socket.AF_INET, data[4:8]), 8
    elif atyp == 4:
        host, off = socket.inet_ntop(socket.AF_INET6, data[4:20]), 20
    else:
        n = data[4]
        host, off = data[5:5 + n].decode(), 5 + n
    return data[off + 2:], (host, struct.unpack("!H", data[off:off + 2])[0])


async def read_socks_addr(reader, atyp):
    if atyp == 1:
        return socket.inet_ntop(socket.AF_INET, await reader.readexactly(4)), \
            struct.unpack("!H", await reader.readexactly(2))[0]
    if atyp == 4:
        return socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16)), \
            struct.unpack("!H", await reader.readexactly(2))[0]
    if atyp == 3:
        n = (await reader.readexactly(1))[0]
        return (await reader.readexactly(n)).decode(), struct.unpack("!H", await reader.readexactly(2))[0]
    raise ConnectionError("unknown address type")


def dest_of_authority(target: str, default_port: int):
    host, _sep, port = target.rpartition(":")
    return bare_host(host), int(port) if port.isdigit() else default_port


def dest_of_absolute(target: str):
    from urllib.parse import urlsplit
    u = urlsplit(target)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("not an absolute http(s) URL")
    return u.hostname, u.port or (443 if u.scheme == "https" else 80)


class RefServer:
    def __init__(self, host="127.0.0.1", port=0, prefix="v1", auth=None, reject=None, mask_required=False,
                 ping_interval=30.0, tls=False, tls_cert=None, connect_fail=(), udp_idle_min=0.0):
        self.host, self.port, self.prefix = host, port, prefix
        self.auth, self.reject, self.mask_required = auth, reject, mask_required
        self.ping_interval, self.tls, self.connect_fail = ping_interval, tls, set(connect_fail)
        self.tls_cert = tls_cert           # (cert file, key file) to present instead of a fresh self-signed one
        self.udp_idle_min = udp_idle_min
        self.secret = secrets.token_bytes(16)
        self.events, self.listeners, self.tasks = [], {}, set()
        self.server, self.loop, self.conn_seq, self._tmp = None, None, 0, None

    # ------------------------------------------------------------ plumbing

    def event(self, kind, **fields):
        """Records something the tests can wait for. Safe from any thread."""
        ev = {"n": len(self.events), "t": time.monotonic(), "kind": kind, **fields}
        self.events.append(ev)
        log.info("%s", {k: v for k, v in ev.items() if k not in ("headers", "claims")})
        return ev

    def spawn(self, coro):
        task = self.loop.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    async def wait_for(self, pred, timeout=10.0, after=0):
        """Waits until pred(events[after:]) is truthy and returns it, else None."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            found = pred(self.events[after:])
            if found:
                return found
            left = deadline - loop.time()
            if left <= 0:
                return None
            await asyncio.sleep(min(left, 0.02))

    def upgrades(self, after=0):
        return [e for e in self.events[after:] if e["kind"] == "upgrade"]

    # ---------------------------------------------------------- start/stop

    async def start(self):
        self.loop = asyncio.get_running_loop()
        ctx = None
        if self.tls:
            if not self.tls_cert:          # a directory is needed only to write a certificate into
                self._tmp = tempfile.mkdtemp(prefix="wt-ref-")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*(self.tls_cert or make_cert(self._tmp)))
        self.server = await asyncio.start_server(self.on_client, self.host, self.port, ssl=ctx)
        self.port = self.server.sockets[0].getsockname()[1]
        self.event("listening", port=self.port, tls=self.tls)
        return self.port

    async def stop(self):
        if self.server:
            self.server.close()
        for lst in self.listeners.values():
            await lst.close()
        for t in list(self.tasks):
            t.cancel()
        await asyncio.gather(*list(self.tasks), return_exceptions=True)
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)
            self._tmp = None

    # ------------------------------------------------------------- upgrade

    async def on_client(self, reader, writer):
        self.conn_seq += 1
        conn = self.conn_seq
        peer = writer.get_extra_info("peername")
        try:
            head = await asyncio.wait_for(self.read_http_head(reader), HANDSHAKE_TIMEOUT)
            if head is None:
                self.event("bad_request", conn=conn, why="no request head", peer=peer)
                return
            req = Request(head)
            ev = self.event("upgrade", conn=conn, method=req.method, target=req.target, headers=req.headers,
                            tls=self.tls, peer=peer)
            if self.reject:
                ev["answer"] = self.reject
                await self.respond(writer, self.reject, b"Rejected")
                return
            problem = self.check(req)
            if problem is None:
                try:
                    claims = jwt_decode(req.jwt)
                    parse_protocol(claims["p"])
                except (KeyError, ValueError, TypeError) as e:
                    problem = f"bad tunnel token: {e!r}"
                    claims = None
            if problem:
                ev["answer"], ev["why"] = 400, problem
                self.event("rejected", conn=conn, why=problem)
                await self.respond(writer, 400, b"Invalid request")
                return
            ev["claims"], ev["answer"] = claims, 101
            await self.dispatch(conn, reader, writer, req, claims, ev)
        except (asyncio.IncompleteReadError, OSError, asyncio.TimeoutError, ValueError) as e:
            # OSError rather than ConnectionError: a client that refuses the certificate
            # shows up here as an ssl.SSLError, which the narrower clause lets escape
            self.event("client_error", conn=conn, why=repr(e))
        finally:
            try:
                writer.close()
            except Exception:
                pass

    @staticmethod
    async def read_http_head(reader):
        try:
            return await reader.readuntil(b"\r\n\r\n")
        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError):
            return None

    def check(self, req):
        """Why the request is refused, or None. Upstream answers 400 to all of it."""
        want = f"/{self.prefix}/events"
        if req.method != "GET" or req.target != want:
            return f"{req.method} {req.target} is not {want}"
        if (req.header("upgrade") or "").lower() != "websocket":
            return "not a websocket upgrade"
        if not req.header("sec-websocket-key"):
            return "no sec-websocket-key"
        proto = req.header("sec-websocket-protocol") or ""
        if "v1" not in proto.split(",") or "authorization.bearer." not in proto:
            return "no tunnel token in sec-websocket-protocol"
        req.jwt = proto.split("authorization.bearer.", 1)[1].strip()
        if self.auth is not None and req.header("authorization") != self.auth:
            return "wrong authorization header"
        return None

    @staticmethod
    async def respond(writer, status, body):
        reason = {400: "Bad Request", 403: "Forbidden", 404: "Not Found", 502: "Bad Gateway"}.get(status, "Error")
        writer.write(f"HTTP/1.1 {status} {reason}\r\ncontent-length: {len(body)}\r\n\r\n".encode() + body)
        await writer.drain()

    async def accept(self, pending, cookie=None):
        """The 101, in the shape hyper and fastwebsockets give it."""
        key = pending.req.header("sec-websocket-key")
        acc = base64.b64encode(hashlib.sha1(key.encode() + WS_GUID).digest()).decode()
        head = ("HTTP/1.1 101 Switching Protocols\r\n"
                "connection: upgrade\r\n"
                f"sec-websocket-accept: {acc}\r\n"
                "upgrade: websocket\r\n"
                "sec-websocket-protocol: v1\r\n")
        if cookie:
            head += f"cookie: {cookie}\r\n"
        pending.writer.write((head + "\r\n").encode())
        await pending.writer.drain()

    def udp_idle(self, value, default):
        """The idle rule the server applies: the token's, or longer (udp_idle_min)."""
        secs = duration_secs(value, default)
        return max(secs, self.udp_idle_min) if secs is not None else None

    async def dispatch(self, conn, reader, writer, req, claims, ev):
        kind, opts = parse_protocol(claims["p"])
        host, port = bare_host(claims["r"]), int(claims["rp"])
        dest = (host, port)
        if kind in ("tcp", "udp"):
            if dest in self.connect_fail:
                await self.respond(writer, 400, b"Invalid request")
                ev["answer"] = 400
                self.event("connect_failed", conn=conn, dest=dest, why="refused by the test")
                return
            try:
                if kind == "tcp":
                    local_r, local_w = await asyncio.wait_for(asyncio.open_connection(host, port), 10.0)
                    sock = None
                else:
                    sock, udp_addr = await self.udp_connect(host, port)
                    local_r = local_w = None
            except OSError as e:
                # upstream: exec_tunnel fails, which is a bad request too
                await self.respond(writer, 400, b"Invalid request")
                ev["answer"] = 400
                self.event("connect_failed", conn=conn, dest=dest, why=str(e))
                return
            await self.accept(Pending(conn, reader, writer, req, claims, kind))
            tun = Tunnel(self, conn, reader, writer, claims, kind)
            self.event("connected", conn=conn, proto=kind, dest=dest)
            self.start_pings(tun)
            try:
                if kind == "tcp":
                    await self.pipe_tcp(tun, local_r, local_w)
                else:
                    tun.tasks.add(self.spawn(self.udp_receive_connected(sock, tun)))
                    await self.pipe_udp(tun, tun.ingress, lambda data: self.udp_send_connected(sock, data, udp_addr),
                                        self.udp_idle(opts.get("timeout"), 10.0))
            finally:
                await tun.finish(f"{kind} done")
                if local_w is not None:
                    local_w.close()
                if sock is not None:
                    sock.close()
            return

        # reverse tunnel: nothing is answered until a visitor turns up
        lst = self.listeners.get((kind, host, port))
        if lst is None:
            lst = self.listeners[(kind, host, port)] = ReverseListener(self, kind, host, port, opts)
            await lst.start()
        pending = Pending(conn, reader, writer, req, claims, kind)
        lst.submit(pending)
        # Hold the request open until a visitor turns up. at_eof() reads nothing,
        # so the socket is left whole for the tunnel that may already own it.
        while not pending.taken.is_set():
            if reader.at_eof():
                try:
                    lst.awaiters.remove(pending)
                except ValueError:
                    pass
                self.event("awaiter_gone", conn=conn, proto=kind)
                return
            await asyncio.sleep(0.02)
        await pending.done.wait()

    @staticmethod
    async def udp_connect(host, port):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_DGRAM, proto=socket.IPPROTO_UDP)
        family, socktype, proto, _canon, addr = infos[0]
        sock = socket.socket(family, socktype, proto)
        sock.connect(addr)
        sock.setblocking(False)
        return sock, addr

    def start_pings(self, tun):
        async def ping():
            while not tun.done.is_set():
                await asyncio.sleep(self.ping_interval)
                if tun.done.is_set():
                    return
                tun.pings_out += 1
                await tun.write_frame(WS_PING)
        tun.tasks.add(self.spawn(ping()))

    # -------------------------------------------------------------- piping

    async def pipe_tcp(self, tun, reader, writer):
        async def to_visitor():
            while True:
                fr = await tun.read_frame()
                if fr is None or fr[1] == WS_CLOSE:
                    return
                if fr[1] in DATA_OPS:
                    writer.write(fr[2])
                    await writer.drain()
                    tun.s2c += len(fr[2])

        async def to_client():
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    await tun.write_frame(WS_BINARY, data)
            except ConnectionError:
                pass
            await tun.send_close(1000)

        tasks = {self.spawn(to_visitor()), self.spawn(to_client())}
        tun.tasks.update(tasks)
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        await tun.send_close(1000)
        try:
            await asyncio.wait_for(asyncio.wait(tasks), 1.0)
        except asyncio.TimeoutError:
            pass
        for t in tasks:
            t.cancel()
        if not writer.is_closing():
            writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, RuntimeError):
            pass

    async def udp_receive_connected(self, sock, tun):
        """Destination -> client for a connected UDP socket."""
        loop = asyncio.get_running_loop()
        while not tun.done.is_set():
            try:
                data = await loop.sock_recv(sock, 65535)
            except (ConnectionError, OSError, asyncio.CancelledError):
                return
            tun.ingress.put_nowait(data)

    @staticmethod
    async def udp_send_connected(sock, data, addr):
        # the proactor loop has no sock_send(); sendto to the connected address is the same thing
        await asyncio.get_running_loop().sock_sendto(sock, data, addr)

    async def pipe_udp(self, tun, inbox, send, idle):
        """Client -> destination frames on this coroutine; destination -> client
        datagrams are put on `inbox` by whoever owns the socket and leave as
        frames from a task."""
        async def to_client():
            while not tun.done.is_set():
                data = await inbox.get()
                await tun.write_frame(WS_BINARY, data)

        tun.tasks.add(self.spawn(to_client()))
        last = time.monotonic()
        while True:
            left = None if not idle else max(0.01, idle - (time.monotonic() - last))
            try:
                fr = await asyncio.wait_for(tun.read_frame(), left)
            except asyncio.TimeoutError:
                self.event("udp_idle_timeout", conn=tun.conn, idle=idle)
                await tun.send_close(1000)
                break
            if fr is None or fr[1] == WS_CLOSE:
                break
            if fr[1] in DATA_OPS and fr[2]:
                last = time.monotonic()
                try:
                    await send(fr[2])
                except OSError as e:
                    self.event("udp_send_failed", conn=tun.conn, why=str(e))


    async def pipe_udp_visitor(self, tun, visitor, idle):
        """A reverse-udp or SOCKS UDP visitor: datagrams go back to the address
        the visitor wrote from, for SOCKS behind a header naming the destination."""
        loop = asyncio.get_running_loop()
        sock, dest = visitor.sock, visitor.dest

        async def send(data):
            if dest is None:
                await loop.sock_sendto(sock, data, visitor.addr)
                return
            if visitor.resolved is None:
                infos = await loop.getaddrinfo(dest[0], dest[1], family=socket.AF_UNSPEC, type=socket.SOCK_DGRAM)
                visitor.resolved = (infos[0][4][0], dest[1])
            ip, port = visitor.resolved
            await loop.sock_sendto(sock, b"\x00\x00\x00" + socks_addr_text(4 if ":" in ip else 1, ip)
                                   + struct.pack("!H", port) + data, visitor.addr)

        await self.pipe_udp(tun, visitor.ingress, send, idle)


def run_cli():
    import argparse

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--prefix", default="v1")
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--auth", help='required value of the authorization header, e.g. "Basic dXNlcjpwYXNz"')
    ap.add_argument("--reject", type=int, help="answer every upgrade with this status")
    ap.add_argument("--mask-required", action="store_true")
    ap.add_argument("--ping-interval", type=float, default=30.0)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(message)s")

    async def main():
        srv = RefServer(args.host, args.port, args.prefix, args.auth, args.reject, args.mask_required,
                        args.ping_interval, args.tls)
        await srv.start()
        print(f"wst_ref_server listening on {args.host}:{srv.port} (tls={args.tls})", flush=True)
        async with srv.server:
            await srv.server.serve_forever()

    asyncio.run(main())


if __name__ == "__main__":
    run_cli()
