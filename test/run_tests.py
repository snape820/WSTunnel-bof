#!/usr/bin/env python3
"""
run_tests.py -- integration tests for the wstunnel BOF.

    python test/run_tests.py [name-fragment ...]      all tests, or those whose name contains a fragment

Each test starts the reference server (test/wst_ref_server.py) in a thread,
loads the BOF through the beacon-style loader (tools/bofload.c) as a
subprocess, and plays the other side: the visitor of a reverse tunnel, the
SOCKS5 or HTTP-proxy client of a local tunnel, the upstream proxy. The loader
removes the BOF image as soon as go() returns -- by default by making it
inaccessible -- so anything that still runs out of the old image is a crash
here, not a theory.

Nothing here needs the real wstunnel: the reference server is a stand-in
written from the upstream source. Interoperability with the real server has
to be confirmed in a lab before an engagement (see README.md).
"""
import asyncio
import base64
import hashlib
import os
import queue
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "test"))
from wst_ref_server import RefServer, WS_GUID, make_chain, ws_frame  # noqa: E402

BOFLOAD = os.path.join(ROOT, "build", "bofload.exe")
OBJ = os.path.join(ROOT, "dist", "wstunnel.x64.o")
LOCAL = "127.0.0.1"
PAYLOAD = bytes(range(256)) * 1024            # 256 KB, every byte value


def check(cond, what):
    if not cond:
        raise AssertionError(what)


def recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf += chunk
    return buf


def free_port():
    held = HeldPort()
    held.release()
    return held.port


class HeldPort:
    """A port free for both TCP and UDP, kept bound by this process until release().
    A socks5 listener binds both, as does the server side of a reverse socks5 or
    reverse udp tunnel, and a machine may reserve ranges for one protocol only
    (netsh int ipv4 show excludedportrange protocol=udp), so "free" has to mean both.
    The number is drawn at random rather than asked of the system: the system hands
    ports out in ascending order, and this machine keeps 600 udp ports in one unbroken
    reserved stretch (hyper-v's doing), so a walk can stay inside it for more tries
    than it is worth planning for."""

    def __init__(self):
        self.socks, self.port = [], 0
        errors = {}
        for _ in range(500):
            port = random.randint(1024, 65535)
            if self._hold(port, errors):
                return
        seen = "; ".join(f"{k}: {len(v)} ports, e.g. {v[:4]}" for k, v in errors.items())
        raise AssertionError(f"no port free for both tcp and udp in 500 tries -- {seen or 'no error recorded'}")

    def _hold(self, port, errors):
        t = socket.socket()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        refused = "tcp"
        try:
            t.bind((LOCAL, port))
            refused = "udp"
            u.bind((LOCAL, port))
        except OSError as e:
            # a collision is one thing; the same error on port after port is the machine
            # refusing sockets, which is worth seeing in the failure. The record names the
            # protocol that refused: the reserved ranges differ between the two.
            key = f"{refused} {getattr(e, 'winerror', e.errno)} {e.strerror}"
            errors.setdefault(key, []).append(port)
            t.close()
            u.close()
            return False
        self.socks, self.port = [t, u], port
        return True

    def release(self):
        for s in self.socks:
            s.close()
        self.socks = []


def sock_addr(host, port):
    """A SOCKS5 address field: IPv4 when it is one, a domain name otherwise."""
    try:
        return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    except OSError:
        raw = host.encode()
        return b"\x03" + bytes([len(raw)]) + raw + struct.pack("!H", port)


def socks5_handshake(sock, creds=None, cmd=1, host="0.0.0.0", port=0):
    """Greets, authenticates, sends one request. Returns (reply code, BND.ADDR, BND.PORT)."""
    methods = b"\x00\x02" if creds else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    ver, method = recvn(sock, 2)
    check(ver == 5 and method != 0xFF, f"SOCKS5 greeting refused (method {method})")
    if method == 2:
        user, password = (c.encode() if isinstance(c, str) else c for c in creds)
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        check(recvn(sock, 2) == b"\x01\x00", "SOCKS5 username/password rejected")
    sock.sendall(b"\x05" + bytes([cmd, 0]) + sock_addr(host, port))
    ver, rep, _rsv, atyp = recvn(sock, 4)
    if atyp == 1:
        bnd = socket.inet_ntoa(recvn(sock, 4))
    elif atyp == 4:
        bnd = socket.inet_ntop(socket.AF_INET6, recvn(sock, 16))
    else:
        bnd = recvn(sock, recvn(sock, 1)[0]).decode()
    return rep, bnd, struct.unpack("!H", recvn(sock, 2))[0]


def socks5_connect(port, host, dport, creds=None, timeout=10.0):
    sock = socket.create_connection((LOCAL, port), timeout=timeout)
    rep, _bnd, _bnd_port = socks5_handshake(sock, creds, 1, host, dport)
    check(rep == 0, f"SOCKS5 CONNECT failed with reply {rep}")
    return sock


def socks5_udp(port, timeout=5.0):
    """UDP ASSOCIATE. Returns (control socket, udp socket, (relay host, relay port))."""
    ctl = socket.create_connection((LOCAL, port), timeout=timeout)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((LOCAL, 0))
    udp.settimeout(timeout)
    rep, bnd, bnd_port = socks5_handshake(ctl, None, 3, "0.0.0.0", 0)
    check(rep == 0, f"SOCKS5 UDP ASSOCIATE failed with reply {rep}")
    return ctl, udp, (LOCAL if bnd in ("0.0.0.0", "::") else bnd, bnd_port)


def socks_udp_send(udp, relay, host, port, payload):
    udp.sendto(b"\x00\x00\x00" + sock_addr(host, port) + payload, relay)


def socks_udp_recv(udp):
    data, _src = udp.recvfrom(65535)
    check(data[:3] == b"\x00\x00\x00" and data[3] in (1, 3, 4), "not a SOCKS5 datagram from the relay")
    off = {1: 10, 4: 22}.get(data[3], 6 + data[4])   # RSV, RSV, FRAG, ATYP, then the address and port
    return data[off:]


def http_connect(port, host, dport, auth=None, timeout=10.0):
    """CONNECT and read the response head. Returns (socket, status line, whole head)."""
    sock = socket.create_connection((LOCAL, port), timeout=timeout)
    head = f"CONNECT {host}:{dport} HTTP/1.1\r\nHost: {host}:{dport}\r\n"
    if auth:
        head += f"Proxy-Authorization: Basic {auth}\r\n"
    sock.sendall((head + "\r\n").encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        reply += recvn(sock, 1)
    return sock, reply.split(b"\r\n")[0].decode(), reply.decode()


def exchange(sock, payload):
    sock.sendall(payload)
    got = recvn(sock, len(payload))
    check(got == payload, f"echo came back wrong: {len(got)} of {len(payload)} bytes, equal={got == payload}")
    return len(payload)


# ------------------------------------------------------------------ server

class Server:
    """The reference server, in its own thread and event loop."""

    def __init__(self, **opts):
        self.srv = RefServer(**opts)
        self.ready, self.stopped = threading.Event(), threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        async def main():
            asyncio.get_running_loop().set_exception_handler(lambda _loop, _ctx: None)   # shutdown cancels tasks
            await self.srv.start()
            self.ready.set()
            while not self.stopped.is_set():
                await asyncio.sleep(0.02)
            await self.srv.stop()
        asyncio.run(main())

    def __enter__(self):
        self.thread.start()
        check(self.ready.wait(15), "the reference server did not start")
        return self

    def __exit__(self, *_):
        self.stopped.set()
        self.thread.join(10)

    @property
    def port(self):
        return self.srv.port

    @property
    def url(self):
        return f"ws://{LOCAL}:{self.srv.port}"

    def events(self, kind=None, pred=lambda e: True):
        return [e for e in self.srv.events if (kind is None or e["kind"] == kind) and pred(e)]

    def count(self, kind, pred=lambda e: True):
        return len(self.events(kind, pred))

    def wait(self, pred, timeout=10.0, after=0):
        """Waits (inside the server loop) until pred(events[after:]) is truthy; returns it or None."""
        fut = asyncio.run_coroutine_threadsafe(self.srv.wait_for(pred, timeout, after), self.srv.loop)
        return fut.result(timeout + 5)

    def wait_kind(self, kind, n=1, timeout=10.0, after=0, pred=lambda e: True):
        def hits(ev):
            found = [e for e in ev if e["kind"] == kind and pred(e)]
            return found if len(found) >= n else None
        got = self.wait(hits, timeout, after)
        check(got is not None, f"only {self.count(kind, pred)} {kind} event(s), wanted {n}")
        return got


class Echo:
    """TCP and UDP echo servers on 127.0.0.1, each in a thread. Records what it got.
    udp_port picks the UDP port instead of leaving it to the system."""

    def __init__(self, tcp=True, udp=True, udp_port=0):
        self.tcp_port = self.udp_port = 0
        self.tcp_bytes = self.udp_datagrams = self.tcp_conns = 0
        self._socks, self._stop = [], False
        if tcp:
            s = socket.socket()
            s.bind((LOCAL, 0))
            s.listen(64)
            self.tcp_port = s.getsockname()[1]
            self._socks.append(s)
            threading.Thread(target=self._tcp_accept, args=(s,), daemon=True).start()
        if udp:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((LOCAL, udp_port))
            self.udp_port = s.getsockname()[1]
            self._socks.append(s)
            threading.Thread(target=self._udp_loop, args=(s,), daemon=True).start()

    def _tcp_accept(self, srv):
        srv.settimeout(0.1)
        while not self._stop:
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.tcp_conns += 1
            threading.Thread(target=self._tcp_echo, args=(c,), daemon=True).start()

    def _tcp_echo(self, c):
        c.settimeout(30)
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                self.tcp_bytes += len(data)
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()

    def _udp_loop(self, s):
        s.settimeout(0.1)
        while not self._stop:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            self.udp_datagrams += 1
            s.sendto(data, addr)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._stop = True
        for s in self._socks:
            s.close()


class Proxy:
    """A dumb upstream HTTP proxy: answers CONNECT and pipes bytes. Records the request."""

    def __init__(self, auth=None):
        self.auth, self.seen, self.conns = auth, [], 0
        self.srv = socket.socket()
        self.srv.bind((LOCAL, 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        self.srv.settimeout(0.1)
        while not self._stop:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.conns += 1
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        c.settimeout(10)
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = c.recv(4096)
                if not chunk:
                    return
                head += chunk
            self.seen.append(head.decode("latin-1"))
            _method, authority, _ver = head.split(b"\r\n")[0].decode().split(" ")
            host, _, port = authority.rpartition(":")
            if self.auth is not None and f"Proxy-Authorization: Basic {self.auth}" not in head.decode("latin-1"):
                c.sendall(b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n")
                return
            up = socket.create_connection((host, int(port)), timeout=10)
            c.sendall(b"HTTP/1.0 200 Connection established\r\n\r\n")
            c.settimeout(None)
            up.settimeout(None)
            threading.Thread(target=self._pipe, args=(c, up), daemon=True).start()
            self._pipe(up, c)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    @staticmethod
    def _pipe(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._stop = True
        self.srv.close()


# --------------------------------------------------------------------- bof

class Bof:
    """bofload.exe running a command script."""

    def __init__(self, script, after="noaccess", align=1, root_ca=None):
        args = [BOFLOAD, "--quiet", "--after", after]
        if align != 1:
            args += ["--align", str(align)]
        if root_ca:
            args += ["--root-ca", root_ca]
        self.p = subprocess.Popen(args + [OBJ] + [str(a) for a in script], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, bufsize=1)
        self.q, self.eq = queue.Queue(), queue.Queue()
        self.lines, self.err = [], []
        self.threads = [threading.Thread(target=self._pump, args=(self.p.stdout, self.q, self.lines), daemon=True),
                        threading.Thread(target=self._pump, args=(self.p.stderr, self.eq, self.err), daemon=True)]
        for t in self.threads:
            t.start()

    @staticmethod
    def _pump(stream, q, sink):
        for line in iter(stream.readline, ""):
            sink.append(line.rstrip("\r\n"))
            q.put(line)

    def until(self, marker, timeout=20.0):
        """Consumes stdout until a line equals marker."""
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise AssertionError(f"bofload never printed {marker!r}; last lines: {self.lines[-6:]} {self.err[-3:]}")
            try:
                line = self.q.get(timeout=left)
            except queue.Empty:
                continue
            if line.rstrip("\r\n") == marker:
                return

    def finish(self, timeout=40.0):
        try:
            self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.p.kill()
            raise AssertionError("bofload did not exit")
        for t in self.threads:
            t.join(5)
        return self.p.returncode


class Run:
    def __init__(self, bof, rc):
        self.rc, self.lines, self.err = rc, bof.lines, bof.err
        self.text = "\n".join(self.lines)

    def check_ok(self):
        check(self.rc == 0, f"bofload exited with {self.rc}: {self.err[-3:]}")
        check("exception" not in " ".join(self.err), f"loader reported a crash: {self.err}")
        check("wstunnel: stopped;" in self.text, f"engine did not report a clean stop:\n{self.text}")

    def log(self):
        return [l[len("  log: "):] for l in self.lines if l.startswith("  log: ")]

    def tunnels(self):
        return [l.strip() for l in self.lines if l.strip().startswith(("-R ", "-L "))]

    def vm(self):
        return [int(l.split()[1]) for l in self.lines if l.startswith("VM ")]

    def vmx(self):
        """Executable private regions at each vmx command: (count, bytes)."""
        out = []
        for l in self.lines:
            if l.startswith("VMX ") and " regions, " in l:
                parts = l.replace(",", "").split()
                out.append((int(parts[1]), int(parts[3])))
        return out


class Engine:
    """The BOF running one tunnel command line until the test releases it."""

    def __init__(self, cmdline, after="noaccess", align=1, root_ca=None):
        self.flag = os.path.join(tempfile.gettempdir(), f"wt-test-{os.getpid()}-{time.time_ns()}")
        self.bof = Bof(["vmstat", "run", cmdline, "echo", "READY", "waitfile", self.flag,
                        "status", "log", "stop", "vmstat"], after, align, root_ca)
        self.bof.until("READY")

    def done(self):
        """Ends the run (status, stop) and returns everything that was printed."""
        fd = os.open(self.flag, os.O_CREAT | os.O_WRONLY)
        os.close(fd)
        try:
            return Run(self.bof, self.bof.finish())
        finally:
            try:
                os.remove(self.flag)
            except OSError:
                pass


def must_not_bind(cmdline, needle):
    """A listener that cannot be bound fails the engine at start; go() says so."""
    bof = Bof(["run", cmdline])
    bof.finish()
    check(any(needle in l for l in bof.lines), f"{needle!r} not reported:\n" + "\n".join(bof.lines))


# ------------------------------------------------------------------ tests

def test_selftest():
    """Known-answer checks inside the loaded object, under every loader mode."""
    for mode, align in (("cc", 1), ("noaccess", 1), ("reuse", 1), ("noaccess", 16), ("reuse", 16)):
        bof = Bof(["selftest"], mode, align)
        rc = bof.finish()
        text = "\n".join(bof.lines)
        check(rc == 0 and "selftest: all checks passed" in text and "[FAIL]" not in text,
              f"selftest under {mode}/{align}: rc={rc}\n{text}")


def test_usage_and_bad_input():
    bof = Bof(["usage"])
    bof.finish()
    check(any("usage: wstunnel" in l for l in bof.lines), "no usage text")
    bof = Bof(["raw", "go", "--help"])
    bof.finish()
    check(any("usage: wstunnel" in l for l in bof.lines), f"a raw --help string did not reach usage:\n{bof.lines}")
    bof = Bof(["rawn", "go", "--help"])
    rc = bof.finish()
    check(rc == 0 and any("usage: wstunnel" in l for l in bof.lines),
          f"an unterminated raw argument failed: rc={rc}\n{bof.lines}\n{bof.err}")
    bof = Bof(["run", "-R socks5://0.0.0.0:1080"])
    bof.finish()
    check(any("server" in l and "wstunnel: " in l for l in bof.lines), f"a command line without a server:\n{bof.lines}")
    held = socket.socket()                      # a port this test keeps: the engine cannot have it
    held.bind((LOCAL, 0))
    held.listen(1)
    must_not_bind(f"ws://{LOCAL}:1 -L tcp://127.0.0.1:{held.getsockname()[1]}:{LOCAL}:9", "cannot listen")
    held.close()
    bof = Bof(["status"])
    bof.finish()
    check(any("no engine is running" in l for l in bof.lines), bof.lines)


def test_reverse_socks5():
    """A visitor uses the SOCKS5 server; the token, the headers and the frames are as upstream."""
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R socks5://127.0.0.1:{lport}")
        try:
            st.wait_kind("listen")
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            n = exchange(sock, PAYLOAD)
            sock.close()
            st.wait_kind("tunnel_end")
            end = st.events("tunnel_end")[0]
            up = st.events("upgrade", lambda e: e.get("answer") == 101)[0]
            claims = up["claims"]
            check(claims["p"] == {"ReverseSocks5": {"timeout": {"secs": 30, "nanos": 0}, "credentials": None}},
                  f"the token describes something else: {claims['p']}")
            check(claims["r"] == "127.0.0.1" and claims["rp"] == lport, f"the token names {claims['r']}:{claims['rp']}")
            check(len(claims["id"]) == 36 and claims["id"][14] == "7", f"id is not a UUID v7: {claims['id']}")
            headers = [(name.lower(), value) for name, value in up["headers"]]
            check([name for name, _v in headers][:5] == ["host", "upgrade", "connection", "sec-websocket-key",
                                                        "sec-websocket-version"], f"header order {[n for n, _ in headers]}")
            check(up["target"] == "/v1/events" and dict(headers)["host"] == f"127.0.0.1:{st.port}", "request line or host")
            check(dict(headers)["upgrade"] == "websocket" and "authorization.bearer." in dict(headers)["sec-websocket-protocol"],
                  "not an upgrade with a tunnel token")
            check(end["c2s"] == n and end["s2c"] == n and end["unmasked_in"] > 0 and end["masked_in"] == 0,
                  f"bytes {end['c2s']}/{end['s2c']} of {n}, masked {end['masked_in']}")
            check(echo.tcp_conns == 1 and echo.tcp_bytes == n, "the echo server saw something else")
            # the client offers a fresh request as soon as the visitor is gone
            st.wait_kind("upgrade", 2, timeout=6.0)
            check(st.count("upgrade") == 2, f"{st.count('upgrade')} requests, expected 2")
        finally:
            run = eng.done()
        run.check_ok()
        check(any("visitors=1" in l for l in run.tunnels()), f"status does not show the visitor:\n{run.text}")


def test_reverse_socks5_many_and_bulk():
    """30 visitors at once, and 4 MB through one of them."""
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R socks5://127.0.0.1:{lport}")
        try:
            st.wait_kind("listen")
            socks = [socks5_connect(lport, LOCAL, echo.tcp_port) for _ in range(30)]
            big = os.urandom(4 << 20)
            for i, s in enumerate(socks):
                s.sendall(f"hello {i}".encode())
            for i, s in enumerate(socks):
                check(recvn(s, len(f"hello {i}")) == f"hello {i}".encode(), f"visitor {i} got the wrong bytes")
            socks[7].sendall(big)
            check(recvn(socks[7], len(big)) == big, "4 MB did not come back intact")
            for s in socks:
                s.close()
            st.wait_kind("tunnel_end", 30, timeout=20.0)
            check(echo.tcp_conns == 30, f"the echo server saw {echo.tcp_conns} connections")
        finally:
            run = eng.done()
        run.check_ok()


def test_reverse_socks5_credentials():
    """?login&password make the server demand RFC 1929 authentication."""
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R socks5://127.0.0.1:{lport}?login=alice&password=s3cret")
        try:
            st.wait_kind("listen")
            bad = socket.create_connection((LOCAL, lport), timeout=5)
            try:
                socks5_handshake(bad, ("alice", "wrong"), 1, LOCAL, echo.tcp_port)
                raise AssertionError("the server accepted a wrong password")
            except AssertionError as e:
                check("rejected" in str(e), f"wrong password: {e!r}")
            bad.close()
            st.wait_kind("proxy_auth_failed")
            sock = socks5_connect(lport, LOCAL, echo.tcp_port, ("alice", "s3cret"))
            exchange(sock, b"alice is in")
            sock.close()
            st.wait_kind("tunnel_end")
        finally:
            run = eng.done()
        run.check_ok()
        up = st.events("upgrade", lambda e: e.get("answer") == 101)[0]
        check(up["claims"]["p"]["ReverseSocks5"]["credentials"] == ["alice", "s3cret"], up["claims"]["p"])


def test_reverse_socks5_udp():
    """UDP ASSOCIATE on the reverse SOCKS5 server: the cookie carries a Udp destination."""
    with Server() as st, Echo(udp=True) as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R socks5://127.0.0.1:{lport} --debug")
        try:
            st.wait_kind("listen")
            ctl, udp, relay = socks5_udp(lport)
            for i in range(5):
                socks_udp_send(udp, relay, LOCAL, echo.udp_port, f"datagram {i}".encode())
                try:
                    got = socks_udp_recv(udp)
                except TimeoutError:
                    # say on which leg it went missing: the echo server's count tells whether
                    # it arrived there, and the engine's own log (hence --debug) what it did
                    kinds = ("upgrade", "visitor", "pair", "tunnel_end", "udp_idle_timeout", "udp_send_failed",
                             "awaiter_gone", "awaiter_dead", "visitor_unclaimed")
                    raise AssertionError(f"datagram {i} did not come back; the echo server saw {echo.udp_datagrams} datagrams; "
                                         f"server events: {[(e['kind'], e.get('proto'), e.get('why', '')) for e in st.events() if e['kind'] in kinds]}\n"
                                         f"--- bof output:\n{eng.done().text}")
                check(got == f"datagram {i}".encode(), f"datagram {i}: {got!r}")
            pair = st.wait_kind("pair", pred=lambda e: e["proto"] == "udp")[0]
            check(list(pair["dest"]) == [LOCAL, echo.udp_port] and pair["idle"] == 30.0, f"pair event {pair}")
            check(pair["cookie_p"] == {"Udp": {"timeout": {"secs": 30, "nanos": 0}}}, f"cookie says {pair['cookie_p']}")
            ctl.close()
            udp.close()
        finally:
            run = eng.done()
        run.check_ok()
        check(echo.udp_datagrams == 5, f"the echo server saw {echo.udp_datagrams} datagrams")


def test_udp_port_unreachable():
    """A datagram to a port nobody listens on comes back as an ICMP port-unreachable, which
    Windows hands to a connected UDP socket as an error on its next receive. That must not
    end the session: the next datagram for the same destination leaves on the same tunnel,
    and what the destination sends back is still delivered."""
    with Server() as st:
        held = HeldPort()
        dead = held.port
        held.release()
        lport = free_port()
        eng = Engine(f"{st.url} -R socks5://127.0.0.1:{lport} --debug")
        try:
            st.wait_kind("listen")
            ctl, udp, relay = socks5_udp(lport)
            socks_udp_send(udp, relay, LOCAL, dead, b"is anybody there?")
            st.wait_kind("pair", pred=lambda e: e["proto"] == "udp" and list(e["dest"]) == [LOCAL, dead])
            time.sleep(0.3)                       # the datagram has gone out and its unreachable report has come back
            udp.settimeout(0.05)
            try:
                udp.recvfrom(65535)
                check(False, "something answered on the port that was supposed to be closed")
            except TimeoutError:
                pass
            finally:
                udp.settimeout(5.0)
            with Echo(udp=True, udp_port=dead) as echo:
                socks_udp_send(udp, relay, LOCAL, dead, b"up now")
                check(socks_udp_recv(udp) == b"up now", "no answer from the destination after it came up")
                socks_udp_send(udp, relay, LOCAL, dead, b"and again")
                check(socks_udp_recv(udp) == b"and again", "the second datagram after it came up")
            ctl.close()
            udp.close()
        finally:
            run = eng.done()
        run.check_ok()
        pairs = st.events("pair", lambda e: e["proto"] == "udp")
        check(len(pairs) == 1, f"the same destination was tunneled {len(pairs)} times; it should have kept its session: {pairs}")
        check(echo.udp_datagrams == 2, f"the echo server saw {echo.udp_datagrams} datagrams")


def test_reverse_tcp():
    """Static port forward: the server listens, this host connects to the fixed destination."""
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R tcp://0.0.0.0:{lport}:{LOCAL}:{echo.tcp_port}")
        try:
            st.wait_kind("listen")
            socks = [socket.create_connection((LOCAL, lport), timeout=10) for _ in range(5)]
            total = 0
            for s in socks:
                total += exchange(s, PAYLOAD[:60000])
            socks[0].shutdown(socket.SHUT_WR)           # a visitor that is done sending: the tunnel must end cleanly
            socks[0].close()
            st.wait_kind("tunnel_end", 1)
            for s in socks[1:]:
                s.close()
            st.wait_kind("tunnel_end", 5, timeout=15.0)
            check(echo.tcp_conns == 5 and echo.tcp_bytes == total,
                  f"the echo server saw {echo.tcp_conns} connections, {echo.tcp_bytes} bytes")
            up = st.events("upgrade")[0]
            check(up["claims"]["p"] == "ReverseTcp" and up["claims"]["r"] == "0.0.0.0" and up["claims"]["rp"] == lport,
                  f"token {up['claims']}")
        finally:
            run = eng.done()
        run.check_ok()
        check(any("visitors=5" in l for l in run.tunnels()), f"status:\n{run.text}")


def test_reverse_udp():
    """Datagrams to a UDP listener on the server, with the idle timeout from ?timeout_sec.
    The server is held to a longer idle rule, so only the BOF's own timeout can end the session."""
    with Server(udp_idle_min=30) as st, Echo(udp=True) as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R udp://127.0.0.1:{lport}:{LOCAL}:{echo.udp_port}?timeout_sec=2")
        try:
            st.wait_kind("listen")
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(5)
            for i in range(3):
                u.sendto(f"ping {i}".encode(), (LOCAL, lport))
                data, _ = u.recvfrom(2048)
                check(data == f"ping {i}".encode(), f"reply {data!r}")
            up = st.events("upgrade")[0]
            check(up["claims"]["p"] == {"ReverseUdp": {"timeout": {"secs": 2, "nanos": 0}}} and
                  up["claims"]["r"] == LOCAL and up["claims"]["rp"] == lport, f"token {up['claims']}")
            # nothing flows for 2 s: the client ends the session on its own idle rule
            st.wait_kind("tunnel_end", 1, timeout=8.0)
            end = st.events("tunnel_end")[0]
            check(end["close_in"] == 1000, f"the client did not close on its idle timeout: {end}")
            check(2.0 <= end["secs"] < 4.5 and st.count("udp_idle_timeout") == 0, f"ended by the wrong rule: {end}")
            u.sendto(b"after the timeout", (LOCAL, lport))    # a new visitor: a new request, a new session
            data, _ = u.recvfrom(2048)
            check(data == b"after the timeout", "no session after the idle timeout")
            u.close()
        finally:
            run = eng.done()
        run.check_ok()
        check(any("visitors=2" in l for l in run.tunnels()), f"status:\n{run.text}")


def test_reverse_http():
    """CONNECT through the reverse HTTP proxy, with and without credentials."""
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R http://127.0.0.1:{lport}")
        try:
            st.wait_kind("listen")
            sock, status, _head = http_connect(lport, LOCAL, echo.tcp_port)
            check(status.endswith("200 OK"), f"CONNECT answered {status}")
            exchange(sock, PAYLOAD[:100000])
            sock.close()
            st.wait_kind("tunnel_end")
            up = st.events("upgrade")[0]
            check(up["claims"]["p"] == {"ReverseHttpProxy": {"timeout": {"secs": 30, "nanos": 0}, "credentials": None}},
                  f"token {up['claims']['p']}")
        finally:
            run = eng.done()
        run.check_ok()
        check(st.count("proxy_auth_failed") == 0, "no credentials were configured")
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -R http://127.0.0.1:{lport}?login=bob&password=hunter2")
        try:
            st.wait_kind("listen")
            sock, status, head = http_connect(lport, LOCAL, echo.tcp_port)
            check(" 407 " in status and 'realm="wstunnel"' in head, f"without credentials: {status} {head!r}")
            sock.close()
            sock, status, _head = http_connect(lport, LOCAL, echo.tcp_port, base64.b64encode(b"bob:hunter2").decode())
            check(status.endswith("200 OK"), f"with credentials: {status}")
            exchange(sock, b"authenticated")
            sock.close()
        finally:
            run = eng.done()
        run.check_ok()


def test_local_socks5():
    """The BOF is the SOCKS5 server; the server connects to the destination."""
    lport = free_port()
    with Server() as st, Echo() as echo:
        eng = Engine(f"{st.url} -L socks5://127.0.0.1:{lport}")
        try:
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            n = exchange(sock, PAYLOAD)
            sock.close()
            st.wait_kind("tunnel_end")
            up, end = st.events("connected")[0], st.events("tunnel_end")[0]
            check(list(up["dest"]) == [LOCAL, echo.tcp_port], f"the server connected to {up['dest']}")
            check(st.events("upgrade")[0]["claims"]["p"] == {"Tcp": {"proxy_protocol": False}},
                  f"token {st.events('upgrade')[0]['claims']['p']}")
            check(end["c2s"] == n and end["s2c"] == n and end["masked_in"] == 0, f"bytes {end['c2s']}/{end['s2c']}")
            # a destination that refuses: the client is told, with a general failure
            s2 = socket.create_connection((LOCAL, lport), timeout=10)
            rep, _b, _p = socks5_handshake(s2, None, 1, LOCAL, echo.udp_port)    # nothing listens there for TCP
            check(rep == 1, f"the reply to an unreachable destination was {rep}")
            check(s2.recv(1) == b"", "the SOCKS connection stayed open after a failure")
            s2.close()
        finally:
            run = eng.done()
        run.check_ok()
        check(any("sessions=2" in l for l in run.tunnels()), f"status:\n{run.text}")


def test_local_socks5_credentials():
    lport = free_port()
    with Server() as st, Echo() as echo:
        eng = Engine(f"{st.url} -L socks5://127.0.0.1:{lport}?login=carol&password=pw")
        try:
            s0 = socket.create_connection((LOCAL, lport), timeout=10)
            s0.sendall(b"\x05\x01\x00")
            check(recvn(s0, 2) == b"\x05\xff", "a client offering no password was not refused")
            s0.close()
            sock = socks5_connect(lport, LOCAL, echo.tcp_port, ("carol", "pw"))
            exchange(sock, b"with credentials")
            sock.close()
        finally:
            run = eng.done()
        run.check_ok()


def test_local_socks5_udp():
    with Server() as st, Echo(udp=True) as echo:
        held = HeldPort()            # held until the engine starts: the relay wants the listener's port
        lport = held.port
        held.release()
        eng = Engine(f"{st.url} -L socks5://127.0.0.1:{lport}")
        try:
            ctl, udp, relay = socks5_udp(lport)
            check(relay[1] == lport, f"the relay is on {relay}, expected the listener's port")
            for i in range(4):
                socks_udp_send(udp, relay, LOCAL, echo.udp_port, f"d {i}".encode())
                check(socks_udp_recv(udp) == f"d {i}".encode(), f"datagram {i}")
            st.wait_kind("connected")
            up = st.events("upgrade")[0]
            check(up["claims"]["p"] == {"Udp": {"timeout": {"secs": 30, "nanos": 0}}} and up["claims"]["rp"] == echo.udp_port,
                  f"token {up['claims']}")
            ctl.close()
        finally:
            run = eng.done()
        run.check_ok()


def test_local_tcp():
    lport = free_port()
    with Server() as st, Echo() as echo:
        eng = Engine(f"{st.url} -L tcp://127.0.0.1:{lport}:{LOCAL}:{echo.tcp_port}")
        try:
            sock = socket.create_connection((LOCAL, lport), timeout=10)
            n = exchange(sock, PAYLOAD)
            sock.shutdown(socket.SHUT_WR)
            check(sock.recv(1) == b"", "the server did not close after the local side was done")
            sock.close()
            st.wait_kind("tunnel_end")
            check(st.events("tunnel_end")[0]["c2s"] == n, "byte count")
        finally:
            run = eng.done()
        run.check_ok()


def test_local_tcp_unreachable():
    lport = free_port()
    with Server() as st:
        dead = free_port()                       # nothing listens here, so the server cannot connect
        eng = Engine(f"{st.url} -L tcp://127.0.0.1:{lport}:{LOCAL}:{dead}")
        try:
            sock = socket.create_connection((LOCAL, lport), timeout=10)
            check(sock.recv(1) == b"", "the local connection should close when the server cannot connect")
            sock.close()
            st.wait_kind("connect_failed")
        finally:
            run = eng.done()
        run.check_ok()


def test_local_udp():
    lport = free_port()
    with Server() as st, Echo(udp=True) as echo:
        eng = Engine(f"{st.url} -L udp://127.0.0.1:{lport}:{LOCAL}:{echo.udp_port}?timeout_sec=2")
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(5)
            for i in range(3):
                u.sendto(f"u {i}".encode(), (LOCAL, lport))
                data, _ = u.recvfrom(2048)
                check(data == f"u {i}".encode(), f"reply {data!r}")
            up = st.events("upgrade")[0]
            check(up["claims"]["p"] == {"Udp": {"timeout": {"secs": 2, "nanos": 0}}}, f"token {up['claims']['p']}")
            u2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)        # a second client is a second session
            u2.settimeout(5)
            u2.sendto(b"second client", (LOCAL, lport))
            data, _ = u2.recvfrom(2048)
            check(data == b"second client", "the second client got no reply")
            st.wait_kind("connected", 2, timeout=5.0)
            st.wait_kind("tunnel_end", 1, timeout=8.0)                   # 2 s idle ends a session
            u.close()
            u2.close()
        finally:
            run = eng.done()
        run.check_ok()
        check(any("sessions=2" in l for l in run.tunnels()), f"status:\n{run.text}")


def test_local_http():
    lport = free_port()
    with Server() as st, Echo() as echo:
        eng = Engine(f"{st.url} -L http://127.0.0.1:{lport}")
        try:
            sock, status, _head = http_connect(lport, LOCAL, echo.tcp_port)
            check(status.endswith("200 Connection established"), f"CONNECT answered {status}")
            exchange(sock, b"through the local http proxy")
            sock.close()
            # a plain request reaches the echo server untouched, headers included
            plain = socket.create_connection((LOCAL, lport), timeout=10)
            request = f"GET http://{LOCAL}:{echo.tcp_port}/path HTTP/1.1\r\nHost: {LOCAL}\r\n\r\n".encode()
            plain.sendall(request)
            check(recvn(plain, len(request)) == request, "the plain request was not forwarded verbatim")
            plain.close()
        finally:
            run = eng.done()
        run.check_ok()
    lport = free_port()
    with Server() as st, Echo() as echo:
        eng = Engine(f"{st.url} -L http://127.0.0.1:{lport}?login=dave&password=pw2")
        try:
            sock, status, head = http_connect(lport, LOCAL, echo.tcp_port)
            check(" 407 " in status and 'realm="wstunnel"' in head, f"{status} {head!r}")
            sock.close()
        finally:
            run = eng.done()
        run.check_ok()


def test_wss():
    """TLS to the server, reached by name, both directions."""
    with Server(tls=True) as st, Echo() as echo:
        lport, rport = free_port(), free_port()
        eng = Engine(f"wss://localhost:{st.port} -L socks5://127.0.0.1:{lport} -R tcp://0.0.0.0:{rport}:{LOCAL}:{echo.tcp_port}")
        try:
            st.wait_kind("listen")
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            exchange(sock, PAYLOAD[:120000])
            sock.close()
            vis = socket.create_connection((LOCAL, rport), timeout=10)
            exchange(vis, b"over tls, the other direction")
            vis.close()
            st.wait_kind("tunnel_end", 2, timeout=10.0)
        finally:
            run = eng.done()
        run.check_ok()
        check(all(e.get("tls") for e in st.events("upgrade")), "the upgrades did not arrive over TLS")


def verify_refusal(st, cmdline, words, root=None):
    """Runs the engine with --tls-verify-certificate against the running server and checks
    that it refused the certificate, saying each of `words`, and that no tunnel request
    ever reached the server. A refused handshake leaves no trace at the server's
    application layer, so there is nothing to wait for; the first attempt is over within
    a second."""
    eng = Engine(cmdline, root_ca=root)
    try:
        time.sleep(1.5)
    finally:
        run = eng.done()
    run.check_ok()
    check(st.count("upgrade") == 0, f"the handshake should never have completed; server events: {st.events('upgrade')}")
    text = "\n".join(run.tunnels() + run.log()).lower()
    check(all(w in text for w in words), f"status and log do not say {words}:\n{run.text}")


def test_wss_verify_rejects_self_signed():
    """--tls-verify-certificate must refuse a certificate nobody signed."""
    with Server(tls=True) as st:
        verify_refusal(st, f"wss://{LOCAL}:{st.port} --tls-verify-certificate -R socks5://127.0.0.1:{free_port()}",
                       ["certificate rejected", "root not trusted by this host"])


def chain(expired=False):
    """The files of a test CA chain in a directory of their own, which the caller removes:
    cert, key, the root as DER for the loader (--root-ca), and an unrelated root."""
    directory = tempfile.mkdtemp(prefix="wt-chain-")
    return directory, make_chain(directory, expired)


def test_wss_verify_accepts_a_trusted_certificate():
    """The passing case of --tls-verify-certificate, which no other test reaches. Windows
    starts the chain from the roots in its own stores, which a test must not add to: the
    loader is given the test root and points the object's chain building at an engine that
    trusts that root and nothing else. The decision is still windows', on the object's own
    arguments, for a server certificate sent with its intermediate, as CloudFront's is."""
    directory, (cert, key, root, _unrelated) = chain()
    try:
        with Server(tls=True, tls_cert=(cert, key)) as st, Echo() as echo:
            lport = free_port()
            eng = Engine(f"wss://{LOCAL}:{st.port} --tls-verify-certificate -R socks5://127.0.0.1:{lport}", root_ca=root)
            try:
                st.wait_kind("listen")
                s = socks5_connect(lport, LOCAL, echo.tcp_port)
                exchange(s, b"through a verified certificate")
                s.close()
            finally:
                run = eng.done()
        run.check_ok()
        check(not any("certificate" in l.lower() for l in run.tunnels() + run.log()), f"the certificate was not accepted:\n{run.text}")
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_wss_verify_rejects_name_mismatch():
    """The certificate is for 127.0.0.1 and the client reaches the server as 127.0.0.2."""
    directory, (cert, key, root, _unrelated) = chain()
    try:
        with Server(host="127.0.0.2", tls=True, tls_cert=(cert, key)) as st:
            verify_refusal(st, f"wss://127.0.0.2:{st.port} --tls-verify-certificate -R socks5://127.0.0.1:{free_port()}",
                           ["name does not match the certificate"], root)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_wss_verify_rejects_expired_certificate():
    directory, (cert, key, root, _unrelated) = chain(expired=True)
    try:
        with Server(tls=True, tls_cert=(cert, key)) as st:
            verify_refusal(st, f"wss://{LOCAL}:{st.port} --tls-verify-certificate -R socks5://127.0.0.1:{free_port()}",
                           ["certificate has expired"], root)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_wss_verify_rejects_a_root_it_was_not_given():
    """--root-ca is no rubber stamp: handed a root that signed nothing in the server's
    chain, the same engine refuses the certificate, and status says the root is not trusted."""
    directory, (cert, key, _root, unrelated) = chain()
    try:
        with Server(tls=True, tls_cert=(cert, key)) as st:
            verify_refusal(st, f"wss://{LOCAL}:{st.port} --tls-verify-certificate -R socks5://127.0.0.1:{free_port()}",
                           ["root not trusted by this host"], unrelated)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_http_proxy_connect():
    """An upstream proxy between the BOF and the server."""
    with Server() as st, Proxy() as px, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -L socks5://127.0.0.1:{lport} --http-proxy {LOCAL}:{px.port}")
        try:
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            exchange(sock, b"through the upstream proxy")
            sock.close()
            st.wait_kind("connected")
            check(px.seen and px.seen[0].startswith(f"CONNECT {LOCAL}:{st.port} HTTP/1.0"), f"the proxy saw {px.seen}")
        finally:
            run = eng.done()
        run.check_ok()
    with Server() as st, Proxy(auth="dXNlcjpwYXNz") as px, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -L socks5://127.0.0.1:{lport} --http-proxy user:pass@{LOCAL}:{px.port}")
        try:
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            exchange(sock, b"proxy with credentials")
            sock.close()
            st.wait_kind("connected")
        finally:
            run = eng.done()
        run.check_ok()


def test_path_prefix_and_credentials():
    """A shared secret in the path, and the basic credentials upstream sends."""
    with Server(prefix="secret-prefix") as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -P secret-prefix -L socks5://127.0.0.1:{lport}")
        try:
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            exchange(sock, b"secret prefix")
            sock.close()
            st.wait_kind("connected")
        finally:
            run = eng.done()
        run.check_ok()
        check(st.count("rejected") == 0, f"rejected: {st.events('rejected')}")
        up = st.events("upgrade")[0]
        check(up["target"] == "/secret-prefix/events", up["target"])
    with Server(prefix="secret-prefix") as st:
        lport = free_port()
        eng = Engine(f"{st.url} -P another -R socks5://127.0.0.1:{lport}")
        try:
            st.wait_kind("rejected")
            time.sleep(3.0)      # a refused request is not repeated at once: the client backs off
            check(st.count("upgrade") == 1, f"{st.count('upgrade')} requests after a refusal, expected 1")
        finally:
            run = eng.done()
        run.check_ok()
        check(any("rejected by the server" in l for l in run.tunnels()), f"status:\n{run.text}")
    with Server(auth="Basic dXNlcjpwYXNz") as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} --http-upgrade-credentials user:pass -L socks5://127.0.0.1:{lport}")
        try:
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            exchange(sock, b"basic credentials")
            sock.close()
            st.wait_kind("connected")
            up = st.events("upgrade")[0]
            check(("authorization", "Basic dXNlcjpwYXNz") in [(n.lower(), v) for n, v in up["headers"]],
                  "no Authorization header")
        finally:
            run = eng.done()
        run.check_ok()


def test_cdn_gives_up_on_reverse_request():
    """A proxy or CDN in front of the server (CloudFront's origin timeout is 30 s by
    default) may give up waiting for a reverse tunnel's request before the client's own
    30 s are over, answering 504. That is not the server refusing: the request is sent
    again a second later and status must not read 'rejected by the server'."""
    with Server(reject=504) as st:
        p = free_port()
        eng = Engine(f"{st.url} -R socks5://127.0.0.1:{p}")
        try:
            time.sleep(3.2)
            check(st.count("upgrade") >= 3, f"{st.count('upgrade')} requests in 3 s: a 504 should be retried after a second")
        finally:
            run = eng.done()
        run.check_ok()
        check(not any("rejected by the server" in l for l in run.tunnels()), f"status:\n{run.text}")
        check(any("HTTP 504" in l for l in run.tunnels()), f"the status line does not name the 504:\n{run.text}")


def test_ping():
    """Both sides ping; the BOF answers the server's and sends its own."""
    with Server(ping_interval=1.0) as st, Echo() as echo:
        lport = free_port()
        # upstream takes whole seconds only (bare number or s/m/h suffix): 700ms is refused
        eng = Engine(f"{st.url} --websocket-ping-frequency 1 -L tcp://127.0.0.1:{lport}:{LOCAL}:{echo.tcp_port}")
        try:
            sock = socket.create_connection((LOCAL, lport), timeout=10)
            sock.sendall(b"x")
            recvn(sock, 1)
            time.sleep(4.0)
            check(st.count("upgrade") == 1 and st.count("tunnel_end") == 0, "the tunnel was re-opened: pings went unanswered")
            sock.close()
            st.wait_kind("tunnel_end")
            end = st.events("tunnel_end")[0]
            check(end["pings_in"] >= 3 and end["pings_out"] >= 2 and end["pongs_in"] >= 2, f"pings: {end}")
        finally:
            run = eng.done()
        run.check_ok()


def test_masked_frames():
    """--websocket-mask-frame: only then does the server see masked frames."""
    for masked in (False, True):
        with Server() as st, Echo() as echo:
            lport = free_port()
            eng = Engine(f"{st.url} {'--websocket-mask-frame' if masked else ''} -L socks5://127.0.0.1:{lport}")
            try:
                sock = socks5_connect(lport, LOCAL, echo.tcp_port)
                exchange(sock, b"masked" if masked else b"unmasked")
                sock.close()
                st.wait_kind("tunnel_end")
                end = st.events("tunnel_end")[0]
                check((end["masked_in"] > 0) == masked and (end["unmasked_in"] > 0) == (not masked),
                      f"masked={masked}: masked_in {end['masked_in']} unmasked_in {end['unmasked_in']}")
            finally:
                run = eng.done()
            run.check_ok()


def test_replace_and_stop_releases_memory():
    """A second run replaces the first; every stop gives the private copy back.
    The loader keeps the object images it loaded (so that stale code faults), which
    vmstat leaves out of its count; vmx lists executable private regions, where the
    engine's block must be the only one while it runs and none after a stop."""
    with Server() as st:
        p1, p2 = free_port(), free_port()
        flag = os.path.join(tempfile.gettempdir(), f"wt-replace-{time.time_ns()}")
        line = f"{st.url} -R socks5://127.0.0.1:{p2}"
        script = ["vmstat", "vmx", "run", f"{st.url} -R socks5://127.0.0.1:{p1}", "echo", "READY1",
                  "run", line, "echo", "READY2", "vmx", "waitfile", flag, "stop", "sleep", "300", "vmstat", "vmx"]
        for _ in range(2):
            script += ["run", line, "sleep", "400", "stop", "sleep", "300", "vmstat", "vmx"]
        bof = Bof(script)
        try:
            bof.until("READY2")
            st.wait(lambda ev: [e for e in ev if e["kind"] == "listen" and e["bind"][1] == p2], 5.0)
            fd = os.open(flag, os.O_CREAT | os.O_WRONLY)
            os.close(fd)
            rc = bof.finish()
        finally:
            if os.path.exists(flag):
                os.remove(flag)
        run = Run(bof, rc)
        check(rc == 0 and "stopping it first" in run.text and run.text.count("wstunnel: stopped;") == 4,
              f"rc={rc}\n{run.text}")   # the replaced engine, then three stops
        # Each stop closes the connection to the server: the awaiter there goes away.
        # The server notices on its own schedule, so wait for the fourth.
        gone = st.wait(lambda ev: len([e for e in ev if e["kind"] == "awaiter_gone"]) >= 4, 5.0)
        check(gone is not None and st.count("listen_failed") == 0,
              f"the replaced tunnel left no trace at the server: {[e['kind'] for e in st.events()]}")
        vmx = run.vmx()
        check(len(vmx) == 5 and vmx[0] == (0, 0) and vmx[1][0] == 1 and vmx[2:] == [(0, 0)] * 3,
              f"executable private regions (count, bytes) at baseline, running, after each stop: {vmx}")
        check(64 * 1024 <= vmx[1][1] <= 256 * 1024, f"the engine's block is {vmx[1][1]} bytes")
        vm = run.vm()
        check(len(vm) == 4, f"vmstat lines: {vm}")
        # The first engine brings the threadpool thread, winsock and new heap segments up,
        # and a later cycle may touch a few more pages once. A leak would grow on every
        # step alike, so each step is looked at on its own.
        steps = [vm[2] - vm[1], vm[3] - vm[2]]
        check(min(steps) < 64 * 1024, f"private memory steps between engine cycles: {steps} bytes")
        check(vm[1] - vm[0] < 1024 * 1024, f"one-time growth of {vm[1] - vm[0]} bytes is too much for a first engine")


def test_status_before_any_visitor():
    """What an operator sees right after a start: every tunnel listening, even the
    reverse ones (the server confirms nothing, so the line has to follow the pending
    request on its own), and the first log line whole."""
    with Server() as st, Echo() as echo:
        rp, lp = free_port(), free_port()
        flag = os.path.join(tempfile.gettempdir(), f"wt-status-{time.time_ns()}")
        local = f"-L tcp://127.0.0.1:{lp}:{LOCAL}:{echo.tcp_port}"
        bof = Bof(["run", f"{st.url} -R socks5://127.0.0.1:{rp} {local} -R http://127.0.0.1:{free_port()}", "sleep", "600",
                   "status", "log", "echo", "CHECKED", "waitfile", flag, "stop"])
        try:
            bof.until("CHECKED")
            fd = os.open(flag, os.O_CREAT | os.O_WRONLY)
            os.close(fd)
            rc = bof.finish()
        finally:
            if os.path.exists(flag):
                os.remove(flag)
        run = Run(bof, rc)
        run.check_ok()
        check(any(f"-R socks5://127.0.0.1:{rp} | listening | visitors=0 open=0" == l.strip() for l in run.tunnels()),
              f"reverse socks5 status before any visitor:\n{run.text}")
        check(any(l.strip() == f"{local} | listening | sessions=0 open=0" for l in run.tunnels()), f"local status:\n{run.text}")
        first = run.log()[0]
        check(first.endswith(local) and "engine started: " in first, f"the first log line was cut:\n{first}")


def status_after(cmdline, act):
    """Runs cmdline, lets act() play the other side, then returns what status printed."""
    flag = os.path.join(tempfile.gettempdir(), f"wt-fail-{time.time_ns()}")
    bof = Bof(["run", cmdline, "echo", "READY", "waitfile", flag, "status", "stop"])
    try:
        bof.until("READY")
        act()
        time.sleep(0.4)                      # the engine closes its side on its own schedule
        fd = os.open(flag, os.O_CREAT | os.O_WRONLY)
        os.close(fd)
        rc = bof.finish()
    finally:
        if os.path.exists(flag):
            os.remove(flag)
    run = Run(bof, rc)
    run.check_ok()
    return run


def test_status_shows_failures():
    """The operator cannot see the client's side, so a tunnel that cannot work has to
    say why on its status line: an unreachable server, a wrong path prefix, and a
    reverse tunnel whose destination this host cannot reach."""

    def refused(sock):
        check(sock.recv(1) == b"", "the client was not let go")

    lport = free_port()
    run = status_after(f"ws://{LOCAL}:1 -L tcp://127.0.0.1:{lport}:{LOCAL}:9", lambda: refused(socket.create_connection((LOCAL, lport), timeout=10)))
    check(any(l.strip().endswith(f"| listening | sessions=1 open=0 failed=1 | cannot connect to the server") for l in run.tunnels()),
          f"status with an unreachable server:\n{run.text}")

    def socks_refused():
        s = socket.create_connection((LOCAL, lport), timeout=10)
        rep, _b, _p = socks5_handshake(s, None, 1, LOCAL, 9)
        check(rep == 1, f"the SOCKS5 reply to a tunnel that cannot be set up was {rep}")
        refused(s)

    with Server(prefix="secret") as st:
        lport = free_port()
        run = status_after(f"{st.url} -P wrong -L socks5://127.0.0.1:{lport}", socks_refused)
        check(any("failed=1 | rejected by server (HTTP 400)" in l for l in run.tunnels()), f"status with a wrong prefix:\n{run.text}")

        def visitor():
            st.wait(lambda ev: [e for e in ev if e["kind"] == "listen" and e["bind"][1] == rport], 5.0)
            v = socket.create_connection((LOCAL, rport), timeout=10)
            refused(v)

        rport = free_port()
        run = status_after(f"{st.url} -P secret -R tcp://127.0.0.1:{rport}:{LOCAL}:1", visitor)
        check(any(f"-R tcp://127.0.0.1:{rport}:{LOCAL}:1 | listening | visitors=1 open=0 | cannot connect to the destination" == l.strip()
                  for l in run.tunnels()), f"status with an unreachable destination:\n{run.text}")


def test_padded_and_reused_loads():
    """The same tunnels with the loader padding sections and reusing the old image's address."""
    with Server() as st, Echo() as echo:
        lport, lport2 = free_port(), free_port()
        eng = Engine(f"{st.url} -R socks5://127.0.0.1:{lport} -L socks5://127.0.0.1:{lport2}", after="reuse", align=16)
        try:
            st.wait_kind("listen")
            s1 = socks5_connect(lport, LOCAL, echo.tcp_port)
            exchange(s1, PAYLOAD[:200000])
            s2 = socks5_connect(lport2, LOCAL, echo.tcp_port)
            exchange(s2, PAYLOAD[:200000])
            s1.close()
            s2.close()
        finally:
            run = eng.done()
        run.check_ok()


def test_domain_destination():
    """Destinations given as names. Behind a local tunnel the name goes to the server,
    which resolves it. Behind a reverse tunnel this host resolves it, without blocking
    the engine: the lookup runs on a threadpool thread and every address of the answer
    is tried until one connects."""
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} -L socks5://127.0.0.1:{lport}")
        try:
            sock = socks5_connect(lport, "localhost", echo.tcp_port)   # ATYP domain
            exchange(sock, b"by name, resolved by the server")
            sock.close()
            st.wait_kind("connected")
            up = st.events("upgrade")[0]
            check(up["claims"]["r"] == "localhost", f"the token names {up['claims']['r']}")
        finally:
            run = eng.done()
        run.check_ok()
    with Server() as st, Echo(udp=True) as echo:
        rtp, rup = free_port(), free_port()
        eng = Engine(f"{st.url} -R tcp://127.0.0.1:{rtp}:localhost:{echo.tcp_port} "
                     f"-R udp://127.0.0.1:{rup}:localhost:{echo.udp_port}")
        try:
            st.wait_kind("listen")
            vis = socket.create_connection((LOCAL, rtp), timeout=15)
            exchange(vis, b"resolved here")
            vis.close()
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(15)
            u.sendto(b"resolved here too", (LOCAL, rup))
            data, _ = u.recvfrom(2048)
            check(data == b"resolved here too", f"udp reply {data!r}")
            u.close()
        finally:
            run = eng.done()
        run.check_ok()
        check(any("| visitors=1 open=0" in l for l in run.tunnels() if "tcp://127.0.0.1" in l) and
              any("| visitors=1 open=1" in l for l in run.tunnels() if "udp://127.0.0.1" in l),
              f"status (the udp session stays open until its idle timeout):\n{run.text}")


def test_server_name_resolution():
    """The server itself is given as a name."""
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"ws://localhost:{st.port} -L socks5://127.0.0.1:{lport}")
        try:
            sock = socks5_connect(lport, LOCAL, echo.tcp_port)
            exchange(sock, b"server by name")
            sock.close()
        finally:
            run = eng.done()
        run.check_ok()
        up = st.events("upgrade")[0]
        check(dict((n.lower(), v) for n, v in up["headers"])["host"] == f"localhost:{st.port}", "host header")


def test_upgrade_requires_valid_accept():
    """A 101 without Sec-WebSocket-Accept is not a websocket upgrade."""
    listener = socket.socket()
    listener.bind((LOCAL, 0))
    listener.listen(1)
    server_port = listener.getsockname()[1]

    def serve():
        conn = None
        try:
            conn, _ = listener.accept()
            conn.settimeout(5)
            head = b""
            while b"\r\n\r\n" not in head:
                data = conn.recv(4096)
                if not data:
                    return
                head += data
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                         b"Upgrade: websocket\r\nConnection: upgrade\r\n\r\n")
            conn.settimeout(2)
            try:
                conn.recv(1)
            except socket.timeout:
                pass
        except OSError:
            pass
        finally:
            if conn:
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    port = free_port()
    eng = Engine(f"ws://{LOCAL}:{server_port} -L socks5://127.0.0.1:{port}")
    failure = None
    try:
        client = socks5_connect(port, LOCAL, 80, timeout=5)
    except Exception as exc:
        failure = exc
    else:
        client.close()
    finally:
        run = eng.done()
        listener.close()
        thread.join(6)
    run.check_ok()
    check(failure is not None, "the BOF accepted a 101 without Sec-WebSocket-Accept")
    check(any("101 without a valid Sec-WebSocket-Accept" in line for line in run.tunnels()),
          f"the invalid upgrade reason was not reported:\n{run.text}")


def test_upgrade_with_immediate_frame():
    """A valid 101 and the first binary frame may arrive in one TCP write."""
    listener = socket.socket()
    listener.bind((LOCAL, 0))
    listener.listen(1)
    server_port = listener.getsockname()[1]
    result = {"before": None, "after": None}
    errors = []

    def serve():
        conn = None
        try:
            conn, _ = listener.accept()
            conn.settimeout(5)
            head = b""
            while b"\r\n\r\n" not in head:
                data = conn.recv(4096)
                if not data:
                    raise ConnectionError("client closed during upgrade")
                head += data
            key = next(line.split(b":", 1)[1].strip() for line in head.split(b"\r\n")
                       if line.lower().startswith(b"sec-websocket-key:"))
            accept = base64.b64encode(hashlib.sha1(key + WS_GUID).digest())
            response = (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                        b"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            conn.sendall(response + ws_frame(2, b"first"))
            conn.settimeout(2)
            try:
                result["before"] = conn.recv(4096)
            except socket.timeout:
                result["before"] = b""
            conn.sendall(ws_frame(2, b"second"))
            conn.settimeout(5)
            result["after"] = conn.recv(4096)
        except Exception as exc:
            errors.append(exc)
        finally:
            if conn:
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with Echo() as echo:
        bind_port = free_port()
        eng = Engine(f"ws://{LOCAL}:{server_port} -R tcp://127.0.0.1:{bind_port}:{LOCAL}:{echo.tcp_port}")
        try:
            thread.join(12)
            run = eng.done()
        finally:
            listener.close()
            if thread.is_alive():
                thread.join(2)
    run.check_ok()
    check(not thread.is_alive() and not errors, f"upgrade server failed: {errors!r}")
    check(result["before"] and result["before"].endswith(b"first"),
          f"the frame bundled with the upgrade stalled: {result!r}")
    check(result["after"] and result["after"].endswith(b"second"),
          f"the following frame was not exchanged: {result!r}")


def test_tcp_backpressure_preserves_stream():
    """A paused local reader must delay websocket consumption, never drop bytes."""
    payload = os.urandom(8 * 1024 * 1024)
    with Server() as st, Echo() as echo:
        port = free_port()
        eng = Engine(f"{st.url} -L tcp://127.0.0.1:{port}:{LOCAL}:{echo.tcp_port}")
        client = None
        got = bytearray()
        try:
            client = socket.socket()
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            client.settimeout(15)
            client.connect((LOCAL, port))
            client.sendall(payload)
            time.sleep(1.0)  # fill the BOF's local send queue before reading again
            try:
                while len(got) < len(payload):
                    chunk = client.recv(min(65536, len(payload) - len(got)))
                    if not chunk:
                        break
                    got += chunk
            except socket.timeout:
                pass
        finally:
            if client:
                client.close()
            run = eng.done()
        run.check_ok()
        check(bytes(got) == payload,
              f"backpressure changed or lost data: sent={len(payload)} received={len(got)} "
              f"prefix_equal={bytes(got) == payload[:len(got)]}")


def test_quiet():
    with Server() as st, Echo() as echo:
        lport = free_port()
        eng = Engine(f"{st.url} --quiet -L tcp://127.0.0.1:{lport}:{LOCAL}:{echo.tcp_port}")
        run = eng.done()
        run.check_ok()
        check(not run.log(), f"--quiet still logged: {run.log()}")


# -------------------------------------------------------------------- main

def main():
    only = [a for a in sys.argv[1:] if not a.startswith("-")]
    tests = [(n, f) for n, f in globals().items() if n.startswith("test_") and callable(f)]
    tests.sort(key=lambda nf: nf[1].__code__.co_firstlineno)
    if only:
        tests = [t for t in tests if any(o in t[0] for o in only)]
    failed = 0
    for name, fn in tests:
        t0 = time.monotonic()
        try:
            fn()
            print(f"[ok]   {name} ({time.monotonic() - t0:.1f}s)", flush=True)
        except Exception:
            failed += 1
            print(f"[FAIL] {name} ({time.monotonic() - t0:.1f}s)", flush=True)
            traceback.print_exc(limit=3)
    print(f"{len(tests) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
