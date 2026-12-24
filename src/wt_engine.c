/*
 * wt_engine.c -- the tunnel engine.
 *
 * One thread, one WSAPoll loop, and no call that can block on the network.
 * Every socket belongs to exactly one object (a link to the server, a local
 * TCP socket, a listener, a UDP endpoint). Objects never free each other in
 * the middle of dispatch: they mark themselves dead and the loop sweeps at
 * the end of the iteration.
 *
 * A session pairs one link with one local endpoint:
 *   -L tcp/udp/socks5/http  local endpoint first, then a link to the server
 *   -R tcp / -R udp         link first, then a connection to the fixed destination
 *   -R socks5 / -R http     link first; the visitor's destination arrives in
 *                           the Cookie header of the 101, then a connection to it
 * A reverse tunnel keeps exactly one upgrade request outstanding, as the
 * upstream client does, and re-issues it when no visitor arrives within the
 * reply timeout.
 */
#include "wt.h"

#define WT_MAX_SESSIONS 512
#define WT_CONNECT_TIMEOUT_MS 10000
#define WT_TLS_TIMEOUT_MS 10000
#define WT_DNS_TIMEOUT_MS 15000
#define WT_HTTP_TIMEOUT_MS 30000
#define WT_FLUSH_MS 5000
#define WT_LINGER_MS 30000
#define WT_REJECT_DELAY_MS 10000
#define WT_WS_MAX_PAYLOAD (64ULL * 1024 * 1024)
#define WT_TMP_TAIL 512            /* scratch after the receive area, for reply headers */

enum { IO_LINK = 1, IO_TCP, IO_LISTEN, IO_UDPLISTEN, IO_UDP };
enum { LS_RESOLVE, LS_CONNECT, LS_PROXY, LS_TLS, LS_HTTP, LS_OPEN, LS_CLOSING };
enum { SESS_TCP, SESS_UDP };
enum { S_CONNECTING = 1, S_OPEN, S_CLOSING };
enum { HS_NONE = 0, HS_SOCKS5, HS_HTTP };

typedef uint64_t u64;

typedef struct wt_io {
    struct wt_io *next, *prev;
    int type;
    SOCKET s;
    int poll_r, poll_w;
    int dead;
} wt_io;

typedef struct wt_wkr wt_wkr;
typedef struct wt_sess wt_sess;
typedef struct wt_link wt_link;
typedef struct wt_tcp wt_tcp;
typedef struct wt_udp wt_udp;
typedef struct wt_rtun wt_rtun;
typedef struct wt_ltun wt_ltun;
typedef struct wt_dns wt_dns;
typedef struct wt_listen wt_listen;

/* A listening socket: TCP for -L tcp/socks5/http, UDP for -L udp and the SOCKS5 relay. */
struct wt_listen {
    wt_io io;
    wt_wkr *w;
    wt_ltun *lt;
};

/* One GetAddrInfoW lookup, run on a threadpool thread so the loop never waits on DNS. */
struct wt_dns {
    struct wt_dns *next, *prev;
    volatile LONG done;
    int refs;
    char host[256], port[8];
    int code;
    struct addrinfoW *res;
    uint64_t born;
};

struct wt_sess {
    struct wt_sess *next, *prev;
    wt_wkr *w;
    int kind, stage, dead;
    wt_link *lk;
    wt_tcp *tcp;
    wt_udp *udp;
    wt_rtun *rt;
    wt_ltun *lt;
    uint64_t opened_at, close_at;
    int local_eof, remote_eof;
    int counted;                  /* this session is included in its tunnel's open count */
    u64 tx, rx;
    char note[96];
};

/* A TCP socket on the local side: accepted from a listener, or connecting to a destination. */
struct wt_tcp {
    wt_io io;
    wt_wkr *w;
    wt_sess *sess;
    int connected;                /* 0 pending, 1 up, -1 failed */
    int accepted;                 /* inbound from a listener */
    int eof;
    int hs_mode, hs_state;        /* local SOCKS5 / HTTP-proxy handshake */
    int method_sent;
    int http_connect;
    wt_socks_req socks;
    wt_buf outq;                  /* bytes waiting for this socket */
    wt_buf inq;                   /* handshake bytes, then any early payload */
    uint64_t deadline;
    char dest[256];
    int dest_port;
    wt_dns *dns;
    SOCKADDR_STORAGE addrs[WT_MAX_ADDRS];
    int n_addrs, ai;
    SOCKADDR_STORAGE peer;
    int is_udp_ctl;
    int have_creds;
    char login[64], password[64];
    char auth_token[384];         /* base64(user:password) for the HTTP proxy */
    char peer_text[96];
};

/* A UDP endpoint. For -R udp it owns a connected socket to the destination.
   For -L udp and SOCKS5 UDP ASSOCIATE the server owns that socket and this
   object only tracks the client's address and the datagrams in flight. */
struct wt_udp {
    wt_io io;
    wt_wkr *w;
    wt_sess *sess;
    int ready;
    char dest[256];
    int dest_port;
    wt_dns *dns;
    SOCKADDR_STORAGE addrs[WT_MAX_ADDRS];
    int n_addrs, ai;
    SOCKADDR_STORAGE peer;        /* local client replies go to */
    int has_peer;
    wt_io *relay;                 /* socket replies to the client leave on */
    int is_socks;
    int to_dest;                  /* reverse udp: owns a connected socket to the destination */
    char socks_host[256];         /* destination as the client named it */
    int socks_port;
    wt_buf pend;                  /* length-prefixed datagrams waiting for the destination */
    wt_buf back;                  /* length-prefixed datagrams waiting for the link */
    wt_buf frag;                  /* frame payload being reassembled into one datagram */
    uint64_t idle_at;
    int timeout_sec;
    uint64_t deadline;
};

/* One WebSocket to the wstunnel server, plus everything that leads up to it. */
struct wt_link {
    wt_io io;
    wt_wkr *w;
    wt_sess *sess;                /* NULL while the link is a reverse awaiter */
    wt_rtun *rt;
    int state;
    uint64_t deadline;
    char sni[256];
    int use_tls, use_proxy, masked;
    char dial_host[80];           /* server, or the upstream proxy */
    int dial_port;
    wt_dns *dns;
    SOCKADDR_STORAGE addrs[WT_MAX_ADDRS];
    int n_addrs, ai;
    int ptype, ptimeout, pproxy;
    char plogin[64], ppass[64];
    char rhost[256];
    int rport;
    char ws_key[25];
    char jwt[1536];                /* the token sent with the upgrade request */
    int reply_timeout_sec;
    int status;
    int rx_eof;
    wt_tls tls;
    wt_buf in_raw, out_raw;       /* bytes on the socket */
    wt_buf in_plain, out_plain;   /* websocket bytes, inside TLS when used */
    unsigned char head[WT_HEAD_MAX];
    size_t head_len;
    u64 frem;                     /* payload bytes still expected of the current frame */
    int fmasked;
    unsigned char fmask[4];
    u64 foff;                     /* payload offset of the next chunk, for mask indexing */
    uint64_t next_ping;
    int inflight;
    int close_sent;
    char err[192];
};

struct wt_rtun {
    wt_spec sp;
    wt_link *await;
    uint64_t retry_at;
    int delay_ms;
    u64 visitors, failed, rejected;
    int open;
    int stat_idx;
    int shown;                    /* state the status line was last written for */
    uint64_t last_log;
    char last_err[192];
};

struct wt_ltun {
    wt_spec sp;
    wt_io *listen;
    wt_io *relay;                 /* UDP relay: SOCKS5 UDP ASSOCIATE, or -L udp */
    int relay_port;
    u64 accepts, failed;
    int open;
    int stat_idx;
    int stat_udp;
    char last_err[192];           /* why the last session could not be set up, for the status line */
};

struct wt_wkr {
    wt_ctl *ctl;
    wt_cfg cfg;
    CredHandle cred;
    int cred_ok;
    wt_io *io_head, *io_tail;
    wt_sess *sess_head, *sess_tail;
    wt_dns *dns_head, *dns_tail;
    wt_rtun rt[WT_MAX_TUNNELS];
    int n_rt;
    wt_ltun lt[WT_MAX_TUNNELS];
    int n_lt;
    WSAPOLLFD *pfds;
    wt_io **pobjs;
    int pcap;
    unsigned char *tmp;           /* WT_RAW_RCV + WT_TMP_TAIL bytes of receive scratch */
    unsigned char jwt_key[16];
    int n_sess;
    int fatal;
    char fatal_err[256];
};

/* Worker-thread state. Only ever touched from inside the private copy. */
static wt_wkr *g_w;
static char g_req[4096];

#define WLOG(...) wt_ctl_log(g_w->ctl, __VA_ARGS__)
#define WDBG(...) do { if (g_w->cfg.debug) wt_ctl_log(g_w->ctl, __VA_ARGS__); } while (0)

static void link_fail(wt_link *L, const char *why);
static void link_frame(wt_link *L, int opcode, const void *payload, size_t len);
static void sess_destroy(wt_sess *s, const char *why);
static void rt_on_visitor(wt_link *L);
static void rt_ensure_awaiter(wt_wkr *w, wt_rtun *rt, uint64_t now);
static void tcp_flush(wt_tcp *t);
static void lt_show(wt_ltun *lt);
static void rt_show(wt_rtun *rt);
static wt_tcp *tcp_connect_new(wt_wkr *w, wt_sess *s, const char *host, int port);
static wt_udp *udp_new(wt_wkr *w, wt_sess *s, const char *host, int port, int timeout_sec);
static void udp_to_dest(wt_udp *u, const void *d, size_t n);
static void udp_to_client(wt_udp *u, const void *d, size_t n);

/* --------------------------------------------------------------- helpers */

static uint64_t now_ms(void) { return wt_now_ms(); }

static void copy_text(char *dst, size_t cap, const char *src, size_t n)
{
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
}

static void set_port(SOCKADDR_STORAGE *ss, int port)
{
    if (ss->ss_family == AF_INET)
        ((SOCKADDR_IN *)ss)->sin_port = wt_htons((unsigned)port);
    else if (ss->ss_family == AF_INET6)
        ((SOCKADDR_IN6 *)ss)->sin6_port = wt_htons((unsigned)port);
}

static int get_port(const SOCKADDR_STORAGE *ss)
{
    if (ss->ss_family == AF_INET)
        return (int)wt_ntohs(((const SOCKADDR_IN *)ss)->sin_port);
    if (ss->ss_family == AF_INET6)
        return (int)wt_ntohs(((const SOCKADDR_IN6 *)ss)->sin6_port);
    return 0;
}

static int addr_len(const SOCKADDR_STORAGE *ss)
{
    return ss->ss_family == AF_INET6 ? (int)sizeof(SOCKADDR_IN6) : (int)sizeof(SOCKADDR_IN);
}

static int same_peer(const SOCKADDR_STORAGE *a, const SOCKADDR_STORAGE *b)
{
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET)
        return !memcmp(&((const SOCKADDR_IN *)a)->sin_addr, &((const SOCKADDR_IN *)b)->sin_addr, 4) &&
               ((const SOCKADDR_IN *)a)->sin_port == ((const SOCKADDR_IN *)b)->sin_port;
    if (a->ss_family == AF_INET6)
        return !memcmp(&((const SOCKADDR_IN6 *)a)->sin6_addr, &((const SOCKADDR_IN6 *)b)->sin6_addr, 16) &&
               ((const SOCKADDR_IN6 *)a)->sin6_port == ((const SOCKADDR_IN6 *)b)->sin6_port;
    return 0;
}

/* Same host, any port. */
static int same_ip(const SOCKADDR_STORAGE *a, const SOCKADDR_STORAGE *b)
{
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET)
        return !memcmp(&((const SOCKADDR_IN *)a)->sin_addr, &((const SOCKADDR_IN *)b)->sin_addr, 4);
    if (a->ss_family == AF_INET6)
        return !memcmp(&((const SOCKADDR_IN6 *)a)->sin6_addr, &((const SOCKADDR_IN6 *)b)->sin6_addr, 16);
    return 0;
}

static const char *peer_text(const SOCKADDR_STORAGE *ss, char *buf, size_t cap)
{
    char ip[80];

    if (wt_ip_to_text((const SOCKADDR *)ss, ip, sizeof ip) < 0)
        copy_text(ip, sizeof ip, "?", 1);
    wt_snprintf(buf, cap, "%s:%d", ip, get_port(ss));
    return buf;
}

/* Length-prefixed queue of datagrams: [4-byte little-endian length][bytes] */
static int dq_put(wt_buf *b, const void *data, size_t n, size_t cap)
{
    unsigned char hdr[4];

    if (wb_len(b) + n + 4 > cap)
        return -1;
    hdr[0] = (unsigned char)n; hdr[1] = (unsigned char)(n >> 8);
    hdr[2] = (unsigned char)(n >> 16); hdr[3] = (unsigned char)(n >> 24);
    if (wb_put(b, hdr, 4) < 0 || wb_put(b, data, n) < 0)
        return -1;
    return 0;
}

/* Peeks the first datagram; returns its length, or -1 when the queue is empty or partial. */
static int dq_peek(const wt_buf *b, unsigned char **data)
{
    const unsigned char *p;
    size_t n;

    if (wb_len(b) < 4)
        return -1;
    p = wb_data(b);
    n = (size_t)p[0] | ((size_t)p[1] << 8) | ((size_t)p[2] << 16) | ((size_t)p[3] << 24);
    if (wb_len(b) < 4 + n)
        return -1;
    *data = (unsigned char *)(p + 4);
    return (int)n;
}

static void dq_pop(wt_buf *b)
{
    unsigned char *d;
    int n = dq_peek(b, &d);

    if (n >= 0)
        wb_consume(b, (size_t)n + 4);
}

/* --------------------------------------------------------------- sockets */

static void set_nonblock(SOCKET s)
{
    u_long nb = 1;
    WI(ioctlsocket)(s, FIONBIO, &nb);
}

/* The options upstream sets on every TCP socket (protocols::tcp::configure_socket):
   nodelay, and keepalive probes after 60s every 10s. */
static void tcp_tune(SOCKET s)
{
    BOOL one = 1;
    DWORD keep[3] = { 60000, 10000, 0 }, ret = 0;
    int sndbuf = 256 * 1024;

    set_nonblock(s);
    WI(setsockopt)(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    if (WI(WSAIoctl)(s, SIO_KEEPALIVE_VALS, keep, sizeof keep, NULL, 0, &ret, NULL, NULL) != 0)
        WI(setsockopt)(s, SOL_SOCKET, SO_KEEPALIVE, (const char *)&one, sizeof one);
    WI(setsockopt)(s, SOL_SOCKET, SO_SNDBUF, (const char *)&sndbuf, sizeof sndbuf);
}

static SOCKET tcp_socket(int family)
{
    SOCKET s = WI(WSASocketW)(family, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);

    if (s != INVALID_SOCKET)
        tcp_tune(s);
    return s;
}

static SOCKET udp_socket(int family)
{
    SOCKET s = WI(WSASocketW)(family, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    int rcvbuf = 1024 * 1024;

    if (s == INVALID_SOCKET)
        return s;
    set_nonblock(s);
    WI(setsockopt)(s, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof rcvbuf);
    return s;
}

/* Fills out[0] with the numeric address and returns its family, or 0. */
static int ip_sockaddr(const char *ip, int port, SOCKADDR_STORAGE *out)
{
    if (!wt_parse_ip(ip, strlen(ip), out))
        return 0;
    set_port(out, port);
    return out->ss_family;
}

/* --------------------------------------------------------- object lists */

static void io_add(wt_wkr *w, wt_io *io, int type, SOCKET s)
{
    io->type = type;
    io->s = s;
    io->prev = w->io_tail;
    io->next = NULL;
    if (w->io_tail)
        w->io_tail->next = io;
    else
        w->io_head = io;
    w->io_tail = io;
}

static void io_unlink(wt_wkr *w, wt_io *io)
{
    if (io->prev)
        io->prev->next = io->next;
    else
        w->io_head = io->next;
    if (io->next)
        io->next->prev = io->prev;
    else
        w->io_tail = io->prev;
    io->next = io->prev = NULL;
}

/* ------------------------------------------------------------------- dns */

static VOID CALLBACK dns_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    wt_dns *d = (wt_dns *)ctx;
    ADDRINFOW hints;
    wchar_t host[256], port[8];
    struct addrinfoW *res = NULL;

    (void)inst;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_ADDRCONFIG;
    if (wt_utf8_to_wide(d->host, host, sizeof host / sizeof host[0]) >= 0 &&
        wt_utf8_to_wide(d->port, port, sizeof port / sizeof port[0]) >= 0)
        d->code = WI(GetAddrInfoW)(host, port, &hints, &res);
    else
        d->code = WSA_NOT_ENOUGH_MEMORY;
    d->res = res;
    InterlockedExchange(&d->done, 1);
}

/* Returns a referenced lookup, submitting a new one unless a fresh entry covers it. */
static wt_dns *dns_lookup(wt_wkr *w, const char *host, int port)
{
    wt_dns *d;
    char ps[8];

    wt_snprintf(ps, sizeof ps, "%d", port);
    for (d = w->dns_head; d; d = d->next) {
        if (wt_streq(d->host, host) && wt_streq(d->port, ps) && now_ms() - d->born < 30000) {
            d->refs++;
            return d;
        }
    }
    d = (wt_dns *)wt_alloc(sizeof *d);
    if (!d)
        return NULL;
    copy_text(d->host, sizeof d->host, host, strlen(host));
    copy_text(d->port, sizeof d->port, ps, strlen(ps));
    d->refs = 1;
    d->born = now_ms();
    d->prev = w->dns_tail;
    if (w->dns_tail)
        w->dns_tail->next = d;
    else
        w->dns_head = d;
    w->dns_tail = d;
    if (!WI(TrySubmitThreadpoolCallback)(dns_cb, d, NULL)) {
        d->code = WI(WSAGetLastError)();
        InterlockedExchange(&d->done, 1);
    }
    return d;
}

static void dns_release(wt_dns *d)
{
    if (d)
        d->refs--;
}

/* Copies up to max resolved addresses out of a finished lookup. */
static int dns_take(wt_dns *d, SOCKADDR_STORAGE *out, int max)
{
    struct addrinfoW *ai;
    int n = 0;

    for (ai = d->res; ai && n < max; ai = ai->ai_next) {
        if ((ai->ai_family != AF_INET && ai->ai_family != AF_INET6) || !ai->ai_addr ||
            ai->ai_addrlen > (int)sizeof(SOCKADDR_STORAGE))
            continue;
        memcpy(&out[n], ai->ai_addr, (size_t)ai->ai_addrlen);
        n++;
    }
    return n;
}

static void dns_sweep(wt_wkr *w)
{
    wt_dns *d = w->dns_head;

    while (d) {
        wt_dns *next = d->next;
        if (!d->refs && d->done && now_ms() - d->born >= 30000) {
            if (d->prev)
                d->prev->next = d->next;
            else
                w->dns_head = d->next;
            if (d->next)
                d->next->prev = d->prev;
            else
                w->dns_tail = d->prev;
            if (d->res)
                WI(FreeAddrInfoW)(d->res);
            wt_free(d);
        }
        d = next;
    }
}

/* ------------------------------------------------------------------ link */

static void sess_link_up(wt_link *L);
static void sess_link_failed(wt_link *L);
static void sess_remote_eof(wt_sess *s);
static void rt_awaiter_failed(wt_link *L);
static void link_dial(wt_link *L);

/* The link has nothing left to do: hand the session over to its flush deadline. */
static void link_retire(wt_link *L)
{
    if (L->sess) {
        L->sess->lk = NULL;
        L->sess = NULL;
    }
    L->io.dead = 1;
}

static void link_encrypt(wt_link *L)
{
    if (!L->use_tls)
        return;
    while (wb_len(&L->out_plain)) {
        size_t n = wb_len(&L->out_plain);
        if (n > L->tls.sizes.cbMaximumMessage)
            n = L->tls.sizes.cbMaximumMessage;
        if (wt_tls_encrypt(&L->tls, wb_data(&L->out_plain), n, &L->out_raw) < 0) {
            link_fail(L, "tls encrypt failed");
            return;
        }
        wb_consume(&L->out_plain, n);
    }
}

static void link_push(wt_link *L)
{
    while (wb_len(&L->out_raw)) {
        int n = WI(send)(L->io.s, (const char *)wb_data(&L->out_raw), (int)wb_len(&L->out_raw), 0);
        if (n > 0) {
            wb_consume(&L->out_raw, (size_t)n);
            continue;
        }
        if (n < 0 && WI(WSAGetLastError)() == WSAEWOULDBLOCK)
            break;
        link_fail(L, "send to server failed");
        return;
    }
    L->io.poll_w = (L->state == LS_CONNECT) || wb_len(&L->out_raw) > 0;
    if (L->state == LS_CLOSING && !wb_len(&L->out_raw))
        link_retire(L);
}

static void link_flush(wt_link *L)
{
    link_encrypt(L);
    if (!L->io.dead && L->io.s != INVALID_SOCKET)
        link_push(L);
}

static void link_frame(wt_link *L, int opcode, const void *payload, size_t len)
{
    if (L->io.dead || (L->state != LS_OPEN && opcode != WS_CLOSE))
        return;
    ws_put_frame(L->use_tls ? &L->out_plain : &L->out_raw, opcode, payload, len, L->masked);
    link_flush(L);
}

static void link_pull(wt_link *L)
{
    for (;;) {
        int n = WI(recv)(L->io.s, (char *)g_w->tmp, WT_RAW_RCV, 0);
        if (n > 0) {
            if (wb_put(&L->in_raw, g_w->tmp, (size_t)n) < 0) {
                link_fail(L, "out of memory");
                return;
            }
            if (n < WT_RAW_RCV || wb_len(&L->in_raw) >= WT_HWM)
                break;
            continue;
        }
        if (n < 0 && WI(WSAGetLastError)() == WSAEWOULDBLOCK)
            break;   /* drained for now */
        /* 0 is a FIN; a hard error counts the same once what is buffered has been parsed */
        L->rx_eof = 1;
        break;
    }
}

/* CONNECT host:port, in the exact form upstream's connect_with_http_proxy sends. */
static void link_queue_proxy_connect(wt_link *L)
{
    wt_wkr *w = L->w;
    char hj[300], raw[300], b64[420];
    size_t n;

    wt_host_for_jwt(w->cfg.host, hj, sizeof hj);
    n = wt_snprintf(g_req, sizeof g_req, "CONNECT %s:%d HTTP/1.0\r\nHost: %s:%d\r\n", hj, w->cfg.port, hj, w->cfg.port);
    if (w->cfg.proxy_user[0] || w->cfg.proxy_pass[0]) {
        wt_snprintf(raw, sizeof raw, "%s:%s", w->cfg.proxy_user, w->cfg.proxy_pass);
        wt_b64_encode((const unsigned char *)raw, strlen(raw), b64, 0);
        n += wt_snprintf(g_req + n, sizeof g_req - n, "Proxy-Authorization: Basic %s\r\n", b64);
    }
    n += wt_snprintf(g_req + n, sizeof g_req - n, "\r\n");
    if (n + 1 >= sizeof g_req) {
        link_fail(L, "proxy request too large");
        return;
    }
    wb_put(&L->out_raw, g_req, n);
    link_push(L);
}

static void link_queue_upgrade(wt_link *L)
{
    wt_wkr *w = L->w;
    unsigned char key[16];
    size_t n = 0;

    if (wt_rand_bytes(key, sizeof key) < 0) {
        link_fail(L, "no randomness source");
        return;
    }
    wt_b64_encode(key, sizeof key, L->ws_key, 0);
    if (wt_jwt_build(L->jwt, sizeof L->jwt, NULL, L->ptype, L->ptimeout, L->pproxy, L->plogin, L->ppass,
                     L->rhost, L->rport, w->jwt_key) == 0) {
        link_fail(L, "cannot build the tunnel token");
        return;
    }
    /* Header order and lower-case names are what hyper puts on the wire for the upstream client. */
    n += wt_snprintf(g_req + n, sizeof g_req - n, "GET /%s/events HTTP/1.1\r\n", w->cfg.path_prefix);
    n += wt_snprintf(g_req + n, sizeof g_req - n, "host: %s\r\n", w->cfg.host_header);
    n += wt_snprintf(g_req + n, sizeof g_req - n, "upgrade: websocket\r\nconnection: upgrade\r\n");
    n += wt_snprintf(g_req + n, sizeof g_req - n, "sec-websocket-key: %s\r\nsec-websocket-version: 13\r\n", L->ws_key);
    n += wt_snprintf(g_req + n, sizeof g_req - n, "sec-websocket-protocol: v1, authorization.bearer.%s\r\n", L->jwt);
    if (w->cfg.auth[0])
        n += wt_snprintf(g_req + n, sizeof g_req - n, "authorization: %s\r\n", w->cfg.auth);
    n += wt_snprintf(g_req + n, sizeof g_req - n, "%s\r\n", w->cfg.extra_headers);
    if (n + 1 >= sizeof g_req) {
        link_fail(L, "upgrade request too large");
        return;
    }
    wb_put(L->use_tls ? &L->out_plain : &L->out_raw, g_req, n);
    link_flush(L);
}

static void link_fail(wt_link *L, const char *why)
{
    if (L->io.dead)
        return;
    if (!L->err[0])
        copy_text(L->err, sizeof L->err, why, strlen(why));
    if (L->sess)
        sess_link_failed(L);
    else if (L->rt)
        rt_awaiter_failed(L);
    else
        L->io.dead = 1;
}

/* Called once everything received has been parsed and the socket is at EOF. */
static void link_eof(wt_link *L)
{
    if (L->state == LS_CLOSING) {
        link_retire(L);
        return;
    }
    if (L->state == LS_OPEN && L->sess) {
        sess_remote_eof(L->sess);
        return;
    }
    if (!L->err[0]) {
        const char *m = (L->state == LS_HTTP || L->state == LS_PROXY || L->state == LS_TLS)
                            ? "server closed the connection before completing the handshake"
                            : "server closed the connection";
        copy_text(L->err, sizeof L->err, m, strlen(m));
    }
    link_fail(L, L->err);
}

static void ws_unmask(unsigned char *d, size_t n, const unsigned char *m, u64 off)
{
    size_t i;

    for (i = 0; i < n; i++)
        d[i] = (unsigned char)(d[i] ^ m[(i + off) & 3]);
}

/* 1 = leave the current payload untouched until the local TCP queue drains. */
static int link_tcp_paused(const wt_link *L, size_t incoming)
{
    const wt_sess *s = L->sess;
    const wt_tcp *t = s && s->kind == SESS_TCP ? s->tcp : NULL;

    return t && t->connected >= 0 && wb_len(&t->outq) + incoming > WT_HWM;
}

static int link_data(wt_link *L, const unsigned char *p, size_t n, int last)
{
    wt_sess *s = L->sess;
    wt_tcp *t;
    wt_udp *u;

    if (!s || !n)
        return 0;
    s->rx += n;
    if (s->kind == SESS_TCP) {
        t = s->tcp;
        if (t && t->connected >= 0) {
            if (wb_put(&t->outq, p, n) < 0) {
                link_fail(L, "out of memory");
                return -1;
            }
            /* Nothing else will wake this socket: a peer that only answers once it
               has been written to would otherwise wait for ever. */
            if (t->connected == 1)
                tcp_flush(t);
        }
    } else {
        u = s->udp;
        if (!u)
            return 0;
        if (wb_len(&u->frag) + n > WT_UDP_MAX) {
            sess_destroy(s, "datagram too large");
            return 0;
        }
        if (wb_put(&u->frag, p, n) < 0) {
            link_fail(L, "out of memory");
            return -1;
        }
        if (last) {
            /* one frame is one datagram */
            if (u->to_dest)
                udp_to_dest(u, wb_data(&u->frag), wb_len(&u->frag));
            else
                udp_to_client(u, wb_data(&u->frag), wb_len(&u->frag));
            wb_reset(&u->frag);
            if (u->timeout_sec > 0)
                u->idle_at = now_ms() + (uint64_t)u->timeout_sec * 1000;
        }
    }
    return 0;
}

static void link_control(wt_link *L, int op, const unsigned char *payload, size_t len)
{
    if (op == WS_PING) {
        link_frame(L, WS_PONG, payload, len);
        return;
    }
    if (op == WS_CLOSE) {
        if (!L->close_sent) {
            unsigned char code[2] = { 0x03, 0xE8 };   /* 1000 normal closure, as fastwebsockets answers an empty close */
            if (len >= 2) {
                code[0] = payload[0];
                code[1] = payload[1];
            }
            ws_put_frame(L->use_tls ? &L->out_plain : &L->out_raw, WS_CLOSE, code, 2, L->masked);
            L->close_sent = 1;
            link_flush(L);
        }
        if (L->sess)
            sess_remote_eof(L->sess);
        else
            link_fail(L, "server sent a websocket close before the upgrade completed");
    }
}

static void link_frames(wt_link *L)
{
    for (;;) {
        unsigned char *p = wb_data(&L->in_plain);
        size_t n = wb_len(&L->in_plain), avail, need;
        int op, fin, ctl, masked, ext;
        u64 plen;

        if (L->frem) {
            avail = n < L->frem ? n : (size_t)L->frem;
            if (!avail || link_tcp_paused(L, avail))
                return;
            L->inflight = 0;
            if (L->fmasked)
                ws_unmask(p, avail, L->fmask, L->foff);
            L->foff += avail;
            if (link_data(L, p, avail, L->frem == avail) < 0)
                return;
            L->frem -= avail;
            wb_consume(&L->in_plain, avail);
            if (L->io.dead)
                return;
            continue;
        }
        if (n < 2)
            return;
        fin = p[0] & 0x80;
        op = p[0] & 0x0f;
        masked = p[1] & 0x80;
        ext = (p[1] & 0x7f) == 126 ? 2 : (p[1] & 0x7f) == 127 ? 8 : 0;
        ctl = op >= WS_CLOSE;
        if (p[0] & 0x70) {
            link_fail(L, "frame with reserved bits set");
            return;
        }
        if (!(op <= WS_BINARY || (op >= WS_CLOSE && op <= WS_PONG))) {
            link_fail(L, "unknown websocket opcode");
            return;
        }
        need = (size_t)(2 + ext + (masked ? 4 : 0));
        if (n < need)
            return;
        plen = ext == 0 ? (p[1] & 0x7f) : ext == 2 ? wt_be16(p + 2) : ((u64)wt_be32(p + 2) << 32) | wt_be32(p + 6);
        if (plen >= WT_WS_MAX_PAYLOAD) {
            link_fail(L, "frame too large");
            return;
        }
        if (ctl && (!fin || plen > 125)) {
            link_fail(L, "malformed control frame");
            return;
        }
        if (n < need + plen && ctl)
            return;   /* control frames are handled whole */
        avail = n - need;
        if (avail > plen)
            avail = (size_t)plen;
        /* Do not unmask, consume, or change frame state while the destination's
           queue is full. The same bytes will be parsed again after it drains. */
        if (!ctl && link_tcp_paused(L, avail))
            return;
        L->fmasked = masked;
        if (masked) {
            /* The server never masks; stay tolerant of a middlebox that does. */
            memcpy(L->fmask, p + 2 + ext, 4);
            ws_unmask(p + need, avail, L->fmask, 0);
        }
        L->foff = avail;
        L->inflight = 0;
        if (ctl)
            link_control(L, op, p + need, (size_t)plen);
        else if (link_data(L, p + need, avail, avail == plen) < 0)
            return;
        L->frem = plen - avail;
        wb_consume(&L->in_plain, need + avail);
        if (L->io.dead)
            return;
    }
}

static int ci_eq(const unsigned char *v, size_t n, const char *lower)
{
    size_t i;

    for (i = 0; i < n; i++)
        if ((v[i] >= 'A' && v[i] <= 'Z' ? v[i] + 32 : v[i]) != (unsigned char)lower[i])
            return 0;
    return lower[i] == 0;
}

/* RFC 7230 comma-delimited token, with optional whitespace around each item. */
static int ci_token(const unsigned char *v, size_t n, const char *lower)
{
    size_t i = 0;

    while (i < n) {
        size_t first, last;
        while (i < n && (v[i] == ',' || v[i] == ' ' || v[i] == '\t'))
            i++;
        first = i;
        while (i < n && v[i] != ',')
            i++;
        last = i;
        while (last > first && (v[last - 1] == ' ' || v[last - 1] == '\t'))
            last--;
        if (last > first && ci_eq(v + first, last - first, lower))
            return 1;
    }
    return 0;
}

static void link_read_head(wt_link *L)
{
    unsigned char *p = wb_data(&L->in_plain);
    size_t n = wb_len(&L->in_plain), i;
    const unsigned char *v;
    size_t vl;
    int code;

    for (i = 0; i + 4 <= n; i++)
        if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n')
            break;
    if (i + 4 > n) {
        if (n > WT_HEAD_MAX)
            link_fail(L, "server response head too large");
        return;
    }
    if (i + 4 > WT_HEAD_MAX) {
        link_fail(L, "server response head too large");
        return;
    }
    memcpy(L->head, p, i + 4);
    L->head_len = i + 4;
    wb_consume(&L->in_plain, i + 4);
    code = ws_status_code(L->head, L->head_len);
    L->status = code;

    if (code != 101) {
        if (code == 400)
            link_fail(L, "rejected by server (HTTP 400): check the path prefix, credentials and server restrictions");
        else if (code == 404)
            link_fail(L, "server answered HTTP 404: wrong port, or not a wstunnel server");
        else if (code == 401 || code == 403)
            link_fail(L, "server or a proxy in front of it refused the request (HTTP 401/403)");
        else if (code == 504)
            link_fail(L, "a proxy or CDN in front of the server gave up waiting (HTTP 504)");
        else if (code == 502 || code == 503)
            link_fail(L, "a proxy or CDN in front of the server could not reach it (HTTP 502/503)");
        else {
            wt_snprintf(L->err, sizeof L->err, "server answered HTTP %d to the upgrade request", code);
            link_fail(L, L->err);
        }
        return;
    }
    if (!ws_find_header(L->head, L->head_len, "Upgrade", &v, &vl) || !ci_eq(v, vl, "websocket")) {
        link_fail(L, "101 without Upgrade: websocket");
        return;
    }
    if (!ws_find_header(L->head, L->head_len, "Connection", &v, &vl) || !ci_token(v, vl, "upgrade")) {
        link_fail(L, "101 without Connection: upgrade");
        return;
    }
    if (!ws_find_header(L->head, L->head_len, "Sec-WebSocket-Accept", &v, &vl) ||
        !ws_check_accept(L->ws_key, v, vl)) {
        link_fail(L, "101 without a valid Sec-WebSocket-Accept");
        return;
    }
    L->state = LS_OPEN;
    L->deadline = 0;
    L->inflight = 0;
    L->next_ping = L->w->cfg.ping_sec > 0 ? now_ms() + (uint64_t)L->w->cfg.ping_sec * 1000 : 0;
    if (L->rt && !L->sess)
        rt_on_visitor(L);
    else if (L->sess)
        sess_link_up(L);
    else
        link_fail(L, "unexpected 101");
}

static void link_consume(wt_link *L)
{
    if (L->state == LS_PROXY) {
        unsigned char *p = wb_data(&L->in_raw);
        size_t n = wb_len(&L->in_raw), i;
        for (i = 0; i + 4 <= n; i++)
            if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n')
                break;
        if (i + 4 > n) {
            if (n > WT_HEAD_MAX)
                link_fail(L, "proxy response too large");
            return;
        }
        L->status = i + 4 <= WT_HEAD_MAX ? ws_status_code(p, i + 4) : 0;
        wb_consume(&L->in_raw, i + 4);
        if (L->status != 200) {
            link_fail(L, L->status == 407 ? "proxy requires authentication (407)" : "proxy refused the CONNECT");
            return;
        }
        L->state = L->use_tls ? LS_TLS : LS_HTTP;
        L->deadline = now_ms() + (L->use_tls ? WT_TLS_TIMEOUT_MS : L->reply_timeout_sec * 1000);
        if (!L->use_tls)
            link_queue_upgrade(L);
    }

    if (L->state == LS_TLS) {
        int r = wt_tls_handshake(&L->tls, &L->in_raw, &L->out_raw, L->err, sizeof L->err);
        if (r < 0) {
            link_fail(L, L->err);
            return;
        }
        if (r == 1) {
            WDBG("link: tls handshake done");
            if (L->w->cfg.verify_cert && wt_tls_verify(&L->tls, L->sni, L->err, sizeof L->err) < 0) {
                link_fail(L, L->err);
                return;
            }
            L->state = LS_HTTP;
            L->deadline = now_ms() + (uint64_t)L->reply_timeout_sec * 1000;
            link_queue_upgrade(L);
        } else {
            link_flush(L);
            return;
        }
    }

    if (L->use_tls) {
        int r = wt_tls_decrypt(&L->tls, &L->in_raw, &L->in_plain, L->err, sizeof L->err);
        if (r < 0) {
            link_fail(L, L->err);
            return;
        }
        if (r == 1)
            L->rx_eof = 1;
    } else if (wb_len(&L->in_raw)) {
        if (wb_put(&L->in_plain, wb_data(&L->in_raw), wb_len(&L->in_raw)) < 0) {
            link_fail(L, "out of memory");
            return;
        }
        wb_reset(&L->in_raw);
    }

    if (L->state == LS_HTTP) {
        link_read_head(L);
        /* The upgrade and the first websocket frame may share one TCP read. */
        if (!L->io.dead && (L->state == LS_OPEN || L->state == LS_CLOSING) && wb_len(&L->in_plain))
            link_frames(L);
    } else if (L->state == LS_OPEN || L->state == LS_CLOSING) {
        link_frames(L);
    }
    link_flush(L);
}

static void link_connect_done(wt_link *L)
{
    int err = 0, len = sizeof err;

    if (L->io.s == INVALID_SOCKET)
        return;
    WI(getsockopt)(L->io.s, SOL_SOCKET, SO_ERROR, (char *)&err, &len);
    if (err) {
        WI(closesocket)(L->io.s);
        L->io.s = INVALID_SOCKET;
        link_dial(L);   /* next address, if any */
        return;
    }
    if (L->use_proxy) {
        L->state = LS_PROXY;
        L->deadline = now_ms() + WT_TLS_TIMEOUT_MS;
        link_queue_proxy_connect(L);
    } else if (L->use_tls) {
        L->state = LS_TLS;
        L->deadline = now_ms() + WT_TLS_TIMEOUT_MS;
        link_consume(L);
    } else {
        L->state = LS_HTTP;
        L->deadline = now_ms() + (uint64_t)L->reply_timeout_sec * 1000;
        link_queue_upgrade(L);
    }
}

static void link_dial(wt_link *L)
{
    while (L->ai < L->n_addrs) {
        SOCKADDR_STORAGE ss = L->addrs[L->ai++];
        SOCKET s = tcp_socket(ss.ss_family);
        if (s == INVALID_SOCKET)
            continue;
        L->io.s = s;
        if (WI(connect)(s, (SOCKADDR *)&ss, addr_len(&ss)) == 0) {
            L->state = LS_CONNECT;
            link_connect_done(L);
            return;
        }
        if (WI(WSAGetLastError)() == WSAEWOULDBLOCK) {
            L->state = LS_CONNECT;
            L->deadline = now_ms() + WT_CONNECT_TIMEOUT_MS;
            return;
        }
        WI(closesocket)(s);
        L->io.s = INVALID_SOCKET;
    }
    link_fail(L, L->n_addrs ? "cannot connect to the server" : "server address did not resolve");
}

static void link_start(wt_link *L)
{
    wt_wkr *w = L->w;
    const char *dial;
    int port;
    SOCKADDR_STORAGE ss;

    io_add(w, &L->io, IO_LINK, INVALID_SOCKET);
    L->state = LS_RESOLVE;
    if (w->cfg.proxy_host[0]) {
        L->use_proxy = 1;
        dial = w->cfg.proxy_host;
        port = w->cfg.proxy_port;
    } else {
        dial = w->cfg.host;
        port = w->cfg.port;
    }
    if (ip_sockaddr(dial, port, &ss)) {
        L->addrs[L->n_addrs++] = ss;
        link_dial(L);
        return;
    }
    L->dns = dns_lookup(w, dial, port);
    L->deadline = now_ms() + WT_DNS_TIMEOUT_MS;
    if (!L->dns)
        link_fail(L, "cannot start name resolution");
}

static void link_event(wt_io *io, short re)
{
    wt_link *L = (wt_link *)io;

    if (L->state == LS_CONNECT && (re & (POLLOUT | POLLERR | POLLHUP)))
        link_connect_done(L);
    if (L->io.dead)
        return;
    if (re & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
        link_pull(L);
        if (L->io.dead)
            return;
        link_consume(L);
        if (L->io.dead)
            return;
    }
    if (re & POLLOUT) {
        link_push(L);
        if (L->io.dead)
            return;
    }
    if (L->rx_eof)
        link_eof(L);
}

/* Per-iteration housekeeping: deadlines, keepalive, poll intent. */
static void link_tick(wt_link *L, uint64_t now)
{
    wt_sess *s = L->sess;

    if (L->state == LS_RESOLVE) {
        if (L->dns && L->dns->done) {
            L->n_addrs = dns_take(L->dns, L->addrs, WT_MAX_ADDRS);
            dns_release(L->dns);
            L->dns = NULL;
            if (!L->n_addrs)
                link_fail(L, "server address did not resolve");
            else
                link_dial(L);
        } else if (now >= L->deadline) {
            dns_release(L->dns);
            L->dns = NULL;
            link_fail(L, "name resolution timed out");
        }
    } else if (L->state == LS_HTTP && L->rt && !L->sess) {
        /* No visitor arrived before the reply timeout. Upstream treats this as
           routine: the request is simply issued again, with no backoff. */
        if (now >= L->deadline) {
            L->rt->await = NULL;
            L->rt->retry_at = now;
            L->io.dead = 1;
        }
    } else if (L->state == LS_CONNECT || L->state == LS_PROXY || L->state == LS_TLS || L->state == LS_HTTP) {
        if (now >= L->deadline)
            link_fail(L, L->state == LS_HTTP ? "no reply to the upgrade request in time"
                        : L->state == LS_CONNECT ? "connect timed out"
                        : L->state == LS_PROXY ? "proxy did not answer CONNECT in time" : "tls handshake timed out");
    } else if (L->state == LS_OPEN && L->next_ping && now >= L->next_ping) {
        /* Same rule as upstream: a ping counts as unanswered until any frame arrives; three in flight ends the tunnel. */
        if (L->inflight >= 3) {
            link_fail(L, "server stopped answering websocket pings");
            return;
        }
        L->inflight++;
        link_frame(L, WS_PING, NULL, 0);
        L->next_ping = now + (uint64_t)L->w->cfg.ping_sec * 1000;
    }
    if (L->io.dead)
        return;

    L->io.poll_w = (L->state == LS_CONNECT) || wb_len(&L->out_raw) > 0;
    switch (L->state) {
    case LS_PROXY:
    case LS_TLS:
    case LS_HTTP:
        L->io.poll_r = wb_len(&L->in_raw) < WT_HWM;
        break;
    case LS_OPEN:
        L->io.poll_r = wb_len(&L->in_raw) + wb_len(&L->in_plain) < WT_HWM &&
                       !(s && s->kind == SESS_TCP && s->tcp && wb_len(&s->tcp->outq) >= WT_HWM);
        break;
    default:
        L->io.poll_r = 0;
        break;
    }
}

/* --------------------------------------------------------------- sessions */

static void tcp_tick(wt_tcp *t, uint64_t now);
static void udp_tick(wt_udp *u, uint64_t now);
static void tcp_send_now(wt_tcp *t, const void *p, size_t n);
static void tcp_send_str(wt_tcp *t, const char *s);

static size_t link_out_bytes(wt_link *L)
{
    return wb_len(&L->out_plain) + wb_len(&L->out_raw);
}

static wt_link *link_new(wt_wkr *w, wt_rtun *rt)
{
    wt_link *L = (wt_link *)wt_alloc(sizeof *L);
    const char *sni;

    if (!L)
        return NULL;
    L->w = w;
    L->rt = rt;
    L->masked = w->cfg.mask_frames;
    L->use_tls = w->cfg.tls;
    sni = w->cfg.sni[0] ? w->cfg.sni : w->cfg.host;
    copy_text(L->sni, sizeof L->sni, sni, strlen(sni));
    if (L->use_tls && wt_tls_init(&L->tls, &w->cred, L->sni) < 0) {
        wt_free(L);
        return NULL;
    }
    return L;
}

static wt_sess *sess_new(wt_wkr *w, int kind)
{
    wt_sess *s;

    if (w->n_sess >= WT_MAX_SESSIONS)
        return NULL;
    s = (wt_sess *)wt_alloc(sizeof *s);
    if (!s)
        return NULL;
    s->w = w;
    s->kind = kind;
    s->stage = S_CONNECTING;
    s->opened_at = now_ms();
    s->prev = w->sess_tail;
    if (w->sess_tail)
        w->sess_tail->next = s;
    else
        w->sess_head = s;
    w->sess_tail = s;
    w->n_sess++;
    return s;
}

/* Tears the whole session down now. Graceful flushing happens before this, in sess_remote_eof. */
static void sess_destroy(wt_sess *s, const char *why)
{
    if (s->dead)
        return;
    s->dead = 1;
    if (why)
        copy_text(s->note, sizeof s->note, why, strlen(why));
    if (s->lk) {
        wt_link *L = s->lk;
        /* Tell the server while the link still works, so it lets go of its side at once. */
        if (L->state == LS_OPEN && !L->io.dead && !L->close_sent) {
            ws_put_close(L->use_tls ? &L->out_plain : &L->out_raw, 1000, L->masked);
            L->close_sent = 1;
            link_flush(L);
        }
        L->sess = NULL;
        L->io.dead = 1;
        s->lk = NULL;
    }
    if (s->tcp)
        s->tcp->io.dead = 1;
    if (s->udp)
        s->udp->io.dead = 1;
}

static void sess_maybe_finish(wt_sess *s)
{
    if (s && !s->dead && s->stage == S_CLOSING && !s->lk && (!s->tcp || !wb_len(&s->tcp->outq)))
        sess_destroy(s, NULL);
}

/* The server is done: answer its close frame, stop reading the local side, and
   give whatever is still queued for the local socket a moment to drain. */
static void sess_remote_eof(wt_sess *s)
{
    wt_link *L = s->lk;

    if (s->dead || s->stage == S_CLOSING)
        return;
    s->remote_eof = 1;
    if (s->kind == SESS_UDP || !s->tcp) {
        sess_destroy(s, "server closed the tunnel");
        return;
    }
    if (L) {
        if (!L->close_sent) {
            ws_put_close(L->use_tls ? &L->out_plain : &L->out_raw, 1000, L->masked);
            L->close_sent = 1;
        }
        L->state = LS_CLOSING;
        L->io.poll_r = 0;
        link_flush(L);
    }
    s->tcp->io.poll_r = 0;
    s->stage = S_CLOSING;
    s->close_at = now_ms() + WT_FLUSH_MS;
    sess_maybe_finish(s);
}

/* The local application is done sending: tell the server, and keep delivering
   to the application until the server answers with its own close. */
static void sess_local_eof(wt_sess *s)
{
    wt_link *L = s->lk;

    s->local_eof = 1;
    if (s->tcp)
        s->tcp->io.poll_r = 0;
    if (!L || L->state != LS_OPEN) {
        sess_destroy(s, "local side closed before the tunnel was up");
        return;
    }
    if (!L->close_sent) {
        ws_put_close(L->use_tls ? &L->out_plain : &L->out_raw, 1000, L->masked);
        L->close_sent = 1;
        link_flush(L);
    }
    s->close_at = now_ms() + WT_LINGER_MS;
}

/* Bytes from the local side, on their way to the server as one binary frame. */
static void sess_to_remote(wt_sess *s, const void *p, size_t n)
{
    wt_link *L = s->lk;

    if (s->dead || !n)
        return;
    if (!L || L->state != LS_OPEN) {
        /* Only datagrams can arrive before the upgrade completes; stream data waits in the kernel. */
        if (s->udp && dq_put(&s->udp->back, p, n, WT_HWM) < 0)
            sess_destroy(s, "tunnel stalled before it was established");
        return;
    }
    link_frame(L, WS_BINARY, p, n);
    s->tx += n;
}

/* Opens the link for a session whose local side already exists. */
static void sess_open_link(wt_sess *s, int ptype, int timeout_sec, int pproxy,
                           const char *login, const char *pass, const char *rhost, int rport)
{
    wt_wkr *w = s->w;
    wt_link *L = link_new(w, NULL);

    if (!L) {
        sess_destroy(s, w->cfg.tls ? "cannot initialise tls" : "out of memory");
        return;
    }
    L->ptype = ptype;
    L->ptimeout = timeout_sec;
    L->pproxy = pproxy;
    if (login)
        copy_text(L->plogin, sizeof L->plogin, login, strlen(login));
    if (pass)
        copy_text(L->ppass, sizeof L->ppass, pass, strlen(pass));
    copy_text(L->rhost, sizeof L->rhost, rhost, strlen(rhost));
    L->rport = rport;
    L->reply_timeout_sec = WT_HTTP_TIMEOUT_MS / 1000;
    L->sess = s;
    s->lk = L;
    link_start(L);
}

/* The link of a local-session tunnel completed its upgrade. */
static void sess_link_up(wt_link *L)
{
    wt_sess *s = L->sess;
    wt_tcp *t = s ? s->tcp : NULL;
    wt_udp *u = s ? s->udp : NULL;
    unsigned char rep[32], loop[4] = { 127, 0, 0, 1 };
    size_t rn;
    unsigned char *d;
    int dn;

    if (!s || s->dead || s->stage != S_CONNECTING) {
        link_retire(L);
        return;
    }
    s->stage = S_OPEN;
    s->opened_at = now_ms();
    if (t) {
        if (t->hs_mode == HS_SOCKS5 && t->hs_state == 1) {
            /* upstream answers 127.0.0.1:0 as well */
            wt_socks_reply(rep, &rn, 0x00, 1, loop, 0);
            tcp_send_now(t, rep, rn);
        } else if (t->hs_mode == HS_HTTP && t->hs_state == 1 && t->http_connect) {
            tcp_send_str(t, "HTTP/1.1 200 Connection established\r\n\r\n");
        }
        if (wb_len(&t->inq)) {
            /* whatever the client sent after its handshake, including a plain proxy request */
            sess_to_remote(s, wb_data(&t->inq), wb_len(&t->inq));
            wb_reset(&t->inq);
        }
        t->hs_state = 2;
    }
    if (u) {
        while (!L->io.dead && (dn = dq_peek(&u->back, &d)) >= 0) {
            link_frame(L, WS_BINARY, d, (size_t)dn);
            dq_pop(&u->back);
        }
    }
    if (!s->counted) {
        if (s->lt)
            s->lt->open++;
        else if (s->rt)
            s->rt->open++;
        s->counted = 1;
    }
    if (s->w->cfg.debug)
        WLOG("tunnel up (%s)", s->note);
}

/* The link of a session failed: drop the session, telling a local proxy client
   that its request could not be served. */
static void sess_link_failed(wt_link *L)
{
    wt_sess *s = L->sess;
    wt_tcp *t = s ? s->tcp : NULL;

    L->sess = NULL;
    if (s)
        s->lk = NULL;
    L->io.dead = 1;
    if (!s || s->dead)
        return;
    if (s->stage == S_CONNECTING && t && !t->io.dead) {
        unsigned char rep[32], zero[4] = { 0, 0, 0, 0 };
        size_t rn;
        if (t->hs_mode == HS_SOCKS5 && t->hs_state == 1) {
            wt_socks_reply(rep, &rn, 0x01, 1, zero, 0);   /* general failure, as upstream's reply_error */
            tcp_send_now(t, rep, rn);
        } else if (t->hs_mode == HS_HTTP && t->hs_state == 1) {
            tcp_send_str(t, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
        if (s->lt)
            s->lt->failed++;
    }
    /* Nobody sees the client's side of a local tunnel: keep the reason on the
       tunnel's own status line. */
    if (L->err[0]) {
        if (s->lt) {
            copy_text(s->lt->last_err, sizeof s->lt->last_err, L->err, strlen(L->err));
            lt_show(s->lt);
        } else if (s->rt && s->counted) {
            copy_text(s->rt->last_err, sizeof s->rt->last_err, L->err, strlen(L->err));
            rt_show(s->rt);
        }
    }
    if (s->w->cfg.debug)
        WLOG("tunnel failed: %s", L->err);
    sess_destroy(s, L->err);
}

/* Ends a reverse tunnel's visitor session because this host could not reach the
   destination. The server has already told the visitor "success", so the visitor
   only sees its connection close: the reason goes on the tunnel's status line. */
static void sess_dest_failed(wt_sess *s, const char *why)
{
    if (s->rt && s->counted && why) {
        copy_text(s->rt->last_err, sizeof s->rt->last_err, why, strlen(why));
        rt_show(s->rt);
    }
    sess_destroy(s, why);
}

static void sess_tick(wt_sess *s, uint64_t now)
{
    if (s->dead)
        return;
    if (s->stage == S_CLOSING && now >= s->close_at) {
        sess_destroy(s, NULL);
        return;
    }
    if (s->local_eof && now >= s->close_at) {
        sess_destroy(s, "server did not confirm the close");
        return;
    }
    if (s->lk)
        link_tick(s->lk, now);
    if (s->dead)
        return;
    if (s->tcp)
        tcp_tick(s->tcp, now);
    if (s->udp)
        udp_tick(s->udp, now);
}

/* -------------------------------------------------------------- local tcp */

static void tcp_handshake(wt_tcp *t);
static void tcp_connect_done(wt_tcp *t);
static void tcp_dial(wt_tcp *t);
static void udp_ctl_closed(wt_tcp *t);

static void tcp_send_now(wt_tcp *t, const void *p, size_t n)
{
    WI(send)(t->io.s, (const char *)p, (int)n, 0);
}

static void tcp_send_str(wt_tcp *t, const char *s)
{
    tcp_send_now(t, s, strlen(s));
}

static void tcp_flush(wt_tcp *t)
{
    while (wb_len(&t->outq)) {
        int n = WI(send)(t->io.s, (const char *)wb_data(&t->outq), (int)wb_len(&t->outq), 0);
        if (n > 0) {
            wb_consume(&t->outq, (size_t)n);
            continue;
        }
        if (n < 0 && WI(WSAGetLastError)() == WSAEWOULDBLOCK)
            break;
        sess_destroy(t->sess, "local peer is gone");
        return;
    }
    t->io.poll_w = wb_len(&t->outq) > 0;
    if (!wb_len(&t->outq))
        sess_maybe_finish(t->sess);
}

static void tcp_readable(wt_tcp *t)
{
    wt_sess *s = t->sess;
    wt_link *L;
    int n;

    if (!s || s->dead)
        return;

    /* SOCKS5 UDP ASSOCIATE control connection: only its lifetime matters. */
    if (t->is_udp_ctl) {
        n = WI(recv)(t->io.s, (char *)g_w->tmp, WT_RAW_RCV, 0);
        if (n <= 0 && WI(WSAGetLastError)() != WSAEWOULDBLOCK)
            udp_ctl_closed(t);
        return;
    }
    if (s->stage == S_CONNECTING && t->hs_mode != HS_NONE && t->hs_state == 0) {
        size_t room = WT_HS_MAX - wb_len(&t->inq);
        if (!room) {
            sess_destroy(s, "proxy request too large");
            return;
        }
        n = WI(recv)(t->io.s, (char *)g_w->tmp, (int)(room < WT_RAW_RCV ? room : WT_RAW_RCV), 0);
        if (n > 0) {
            wb_put(&t->inq, g_w->tmp, (size_t)n);
            tcp_handshake(t);
        } else if (n == 0) {
            sess_destroy(s, "local client closed during the proxy handshake");
        } else if (WI(WSAGetLastError)() != WSAEWOULDBLOCK) {
            sess_destroy(s, "local client error during the proxy handshake");
        }
        return;
    }
    if (s->stage != S_OPEN || !t->connected)
        return;
    L = s->lk;
    if (!L)
        return;
    for (;;) {
        if (link_out_bytes(L) >= WT_HWM) {
            t->io.poll_r = 0;   /* tcp_tick resumes reads once the link has drained */
            return;
        }
        n = WI(recv)(t->io.s, (char *)g_w->tmp, WT_TCP_CHUNK, 0);
        if (n > 0) {
            sess_to_remote(s, g_w->tmp, (size_t)n);
            if (s->dead)
                return;
            if (n < WT_TCP_CHUNK)
                return;
            continue;
        }
        if (n == 0) {
            t->eof = 1;
            sess_local_eof(s);
            return;
        }
        if (WI(WSAGetLastError)() == WSAEWOULDBLOCK)
            return;
        sess_destroy(s, "local connection was reset");
        return;
    }
}

static void tcp_event(wt_io *io, short re)
{
    wt_tcp *t = (wt_tcp *)io;

    if (!t->accepted && t->connected == 0 && t->io.s != INVALID_SOCKET && (re & (POLLOUT | POLLERR | POLLHUP)))
        tcp_connect_done(t);
    if (t->io.dead)
        return;
    if (re & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
        tcp_readable(t);
        if (t->io.dead)
            return;
    }
    if (re & POLLOUT)
        tcp_flush(t);
}

static void tcp_connect_done(wt_tcp *t)
{
    int err = 0, len = sizeof err;

    WI(getsockopt)(t->io.s, SOL_SOCKET, SO_ERROR, (char *)&err, &len);
    if (err) {
        WI(closesocket)(t->io.s);
        t->io.s = INVALID_SOCKET;
        tcp_dial(t);
        return;
    }
    t->connected = 1;
    t->deadline = 0;
    /* A reverse tunnel's link is already up: the session goes live with the local socket. */
    if (t->sess && !t->sess->dead && t->sess->stage == S_CONNECTING)
        t->sess->stage = S_OPEN;
    tcp_flush(t);
}

/* Tries the next resolved address; marks the endpoint failed when none are left. */
static void tcp_dial(wt_tcp *t)
{
    while (t->ai < t->n_addrs) {
        SOCKADDR_STORAGE ss = t->addrs[t->ai++];
        SOCKET s = tcp_socket(ss.ss_family);
        if (s == INVALID_SOCKET)
            continue;
        t->io.s = s;
        if (WI(connect)(s, (SOCKADDR *)&ss, addr_len(&ss)) == 0) {
            tcp_connect_done(t);
            return;
        }
        if (WI(WSAGetLastError)() == WSAEWOULDBLOCK) {
            t->deadline = now_ms() + WT_CONNECT_TIMEOUT_MS;
            t->io.poll_w = 1;
            return;
        }
        WI(closesocket)(s);
        t->io.s = INVALID_SOCKET;
    }
    t->connected = -1;
    sess_dest_failed(t->sess, "cannot connect to the destination");
}

static wt_tcp *tcp_connect_new(wt_wkr *w, wt_sess *s, const char *host, int port)
{
    wt_tcp *t = (wt_tcp *)wt_alloc(sizeof *t);
    SOCKADDR_STORAGE ss;

    if (!t) {
        sess_destroy(s, "out of memory");
        return NULL;
    }
    t->w = w;
    t->sess = s;
    s->tcp = t;                   /* from here on sess_destroy() looks after the object */
    copy_text(t->dest, sizeof t->dest, host, strlen(host));
    t->dest_port = port;
    io_add(w, &t->io, IO_TCP, INVALID_SOCKET);
    copy_text(t->peer_text, sizeof t->peer_text, host, strlen(host));
    t->deadline = now_ms() + WT_CONNECT_TIMEOUT_MS;
    if (ip_sockaddr(host, port, &ss)) {
        t->addrs[t->n_addrs++] = ss;
        tcp_dial(t);
    } else {
        t->dns = dns_lookup(w, host, port);
        if (!t->dns) {
            t->connected = -1;
            sess_dest_failed(s, "cannot start name resolution");
        }
    }
    return t;
}

static void tcp_tick(wt_tcp *t, uint64_t now)
{
    wt_sess *s = t->sess;

    if (!s || s->dead)
        return;
    if (!t->accepted && t->connected == 0) {
        if (t->dns) {
            if (t->dns->done) {
                t->n_addrs = dns_take(t->dns, t->addrs, WT_MAX_ADDRS);
                dns_release(t->dns);
                t->dns = NULL;
                if (!t->n_addrs) {
                    t->connected = -1;
                    sess_dest_failed(s, "destination did not resolve");
                    return;
                }
                tcp_dial(t);
            } else if (now >= t->deadline) {
                dns_release(t->dns);
                t->dns = NULL;
                t->connected = -1;
                sess_dest_failed(s, "name resolution timed out");
            }
        } else if (t->io.s != INVALID_SOCKET && now >= t->deadline) {
            WI(closesocket)(t->io.s);
            t->io.s = INVALID_SOCKET;
            tcp_dial(t);   /* this address timed out: next one */
        }
        return;
    }
    if (s->stage == S_CONNECTING && t->hs_mode != HS_NONE && t->hs_state == 0 && now >= t->deadline) {
        sess_destroy(s, "local proxy handshake timed out");
        return;
    }
    t->io.poll_w = wb_len(&t->outq) > 0;
    if (t->is_udp_ctl) {
        t->io.poll_r = 1;
    } else if (s->stage == S_CONNECTING && t->hs_mode != HS_NONE && t->hs_state == 0) {
        t->io.poll_r = 1;   /* mid-handshake with a local proxy client */
    } else {
        t->io.poll_r = s->stage == S_OPEN && t->connected == 1 && !t->eof && !s->local_eof &&
                       s->lk && link_out_bytes(s->lk) < WT_LWM;
    }
}

/* SOCKS5 reply whose BND.ADDR is the relay's bind address. */
static void socks_bind_reply(unsigned char *rep, size_t *rn, int code, const char *bind_ip, int port)
{
    SOCKADDR_STORAGE ss;
    const unsigned char *addr;
    int atyp = 1;
    static const unsigned char zero[4] = { 0, 0, 0, 0 };

    if (wt_parse_ip(bind_ip, strlen(bind_ip), &ss) && ss.ss_family == AF_INET) {
        addr = (const unsigned char *)&((SOCKADDR_IN *)&ss)->sin_addr;
    } else if (ss.ss_family == AF_INET6) {
        atyp = 4;
        addr = (const unsigned char *)&((SOCKADDR_IN6 *)&ss)->sin6_addr;
    } else {
        addr = zero;
    }
    wt_socks_reply(rep, rn, code, atyp, addr, port);
}

/* SOCKS5 and HTTP-proxy handshakes with a local client. */
static void tcp_handshake(wt_tcp *t)
{
    wt_sess *s = t->sess;
    wt_ltun *lt = s->lt;
    unsigned char rep[32];
    size_t rn;

    if (!lt) {
        sess_destroy(s, "internal: proxy session without a listener");
        return;
    }
    if (t->hs_mode == HS_SOCKS5) {
        int r;
        for (;;) {
            r = wt_socks5_parse(wb_data(&t->inq), wb_len(&t->inq), t->have_creds ? t->login : NULL,
                                t->have_creds ? t->password : NULL, &t->socks);
            if (r < 0) {
                sess_destroy(s, "malformed SOCKS5 request");
                return;
            }
            if (t->socks.stage == 3) {
                unsigned char no[2] = { 0x05, 0xFF };
                tcp_send_now(t, no, 2);
                sess_destroy(s, "SOCKS5 client offered no acceptable authentication method");
                return;
            }
            if (!t->method_sent) {
                unsigned char m[2];
                wt_socks_method_reply(m, t->socks.method);
                tcp_send_now(t, m, 2);
                t->method_sent = 1;
                wb_consume(&t->inq, t->socks.consumed);
                continue;   /* the rest of the exchange may already be buffered */
            }
            if (t->socks.stage == 5) {
                unsigned char up[2] = { 0x01, t->socks.up_ok ? 0x00 : 0x01 };
                tcp_send_now(t, up, 2);
                wb_consume(&t->inq, t->socks.consumed);
                if (!t->socks.up_ok) {
                    sess_destroy(s, "SOCKS5 username/password rejected");
                    return;
                }
                continue;
            }
            if (r == 0)
                return;
            wb_consume(&t->inq, t->socks.consumed);
            break;
        }
        if (t->socks.cmd == 1) {
            t->hs_state = 1;
            wt_snprintf(s->note, sizeof s->note, "socks5 CONNECT %s:%d from %s", t->socks.host, t->socks.port, t->peer_text);
            sess_open_link(s, WT_P_TCP, 0, 0, NULL, NULL, t->socks.host, t->socks.port);
        } else if (t->socks.cmd == 3) {
            socks_bind_reply(rep, &rn, 0x00, lt->sp.bind, lt->relay_port);
            tcp_send_now(t, rep, rn);
            t->is_udp_ctl = 1;
            t->hs_state = 3;
            wt_snprintf(s->note, sizeof s->note, "socks5 UDP from %s", t->peer_text);
        } else {
            socks_bind_reply(rep, &rn, 0x07, "0.0.0.0", 0);   /* command not supported */
            tcp_send_now(t, rep, rn);
            sess_destroy(s, "unsupported SOCKS5 command");
        }
        return;
    }

    /* HTTP proxy */
    {
        wt_http_req req;
        int r = wt_httpproxy_parse(wb_data(&t->inq), wb_len(&t->inq), t->auth_token[0] ? t->auth_token : NULL, &req);
        if (r == 0) {
            if (wb_len(&t->inq) >= WT_HS_MAX)
                sess_destroy(s, "proxy request too large");
            return;
        }
        if (r < 0) {
            tcp_send_str(t, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            sess_destroy(s, "not an HTTP proxy request");
            return;
        }
        if (!req.auth_ok) {
            tcp_send_str(t, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"wstunnel\"\r\n"
                            "Content-Length: 0\r\nConnection: close\r\n\r\n");
            sess_destroy(s, "proxy authentication failed");
            return;
        }
        t->http_connect = req.is_connect;
        t->hs_state = 1;
        /* A CONNECT request is only the handshake. Anything else is replayed to the
           destination as it came, headers first, as upstream's peek() does. */
        if (req.is_connect)
            wb_consume(&t->inq, req.head_len);
        wt_snprintf(s->note, sizeof s->note, "http %s%s:%d from %s", req.is_connect ? "CONNECT " : "", req.host, req.port, t->peer_text);
        sess_open_link(s, WT_P_TCP, 0, 0, NULL, NULL, req.host, req.port);
    }
}

/* ------------------------------------------------------------------- udp */

static void udp_dial(wt_udp *u);

/* Reverse udp: one datagram toward the destination, queued if the socket would block. */
static void udp_to_dest(wt_udp *u, const void *d, size_t n)
{
    if (!u || u->io.dead)
        return;
    if (!u->ready || wb_len(&u->pend)) {
        if (dq_put(&u->pend, d, n, WT_HWM) < 0)
            sess_destroy(u->sess, "udp backlog overflow");
        return;
    }
    if (WI(send)(u->io.s, (const char *)d, (int)n, 0) == SOCKET_ERROR) {
        if (WI(WSAGetLastError)() != WSAEWOULDBLOCK) {
            sess_destroy(u->sess, "udp send failed");
            return;
        }
        if (dq_put(&u->pend, d, n, WT_HWM) < 0)
            sess_destroy(u->sess, "udp backlog overflow");
        else
            u->io.poll_w = 1;
    }
}

static void udp_flush(wt_udp *u)
{
    unsigned char *d;
    int n;

    while ((n = dq_peek(&u->pend, &d)) >= 0) {
        if (WI(send)(u->io.s, (const char *)d, n, 0) == SOCKET_ERROR) {
            if (WI(WSAGetLastError)() != WSAEWOULDBLOCK) {
                sess_destroy(u->sess, "udp send failed");
                return;
            }
            break;
        }
        dq_pop(&u->pend);
    }
    u->io.poll_w = wb_len(&u->pend) > 0;
}

/* Local udp: one datagram back to the local client, wearing its SOCKS5 header
   when it arrived with one. The header names the destination the client asked
   for, as upstream's own relay does. */
static void udp_to_client(wt_udp *u, const void *d, size_t n)
{
    WSABUF iov[2];
    unsigned char *hdr = g_w->tmp + WT_RAW_RCV;
    DWORD sent = 0;
    int hl = 0;

    if (!u->relay || u->relay->dead || u->relay->s == INVALID_SOCKET)
        return;
    if (u->is_socks) {
        hl = wt_socks_udp_build(hdr, WT_TMP_TAIL, u->socks_host, u->socks_port);
        if (hl < 0)
            return;
    }
    iov[0].buf = (char *)hdr;
    iov[0].len = (ULONG)hl;
    iov[1].buf = (char *)d;
    iov[1].len = (ULONG)n;
    /* UDP is best effort: a relay socket that would block drops the datagram. */
    WI(WSASendTo)(u->relay->s, iov, 2, &sent, 0, (SOCKADDR *)&u->peer, addr_len(&u->peer), NULL, NULL);
}

static void udp_readable(wt_udp *u)
{
    for (;;) {
        int n = WI(recv)(u->io.s, (char *)g_w->tmp, WT_UDP_MAX, 0);
        /* An error here is the ICMP port-unreachable of a datagram sent earlier: it is
           reported once and says nothing about the destination of a later datagram. */
        if (n <= 0)
            return;
        if (u->timeout_sec > 0)
            u->idle_at = now_ms() + (uint64_t)u->timeout_sec * 1000;
        sess_to_remote(u->sess, g_w->tmp, (size_t)n);
        if (u->io.dead)
            return;
    }
}

static void udp_event(wt_io *io, short re)
{
    wt_udp *u = (wt_udp *)io;

    if (re & (POLLIN | POLLERR | POLLHUP)) {
        udp_readable(u);
        if (u->io.dead)
            return;
    }
    if (re & POLLOUT)
        udp_flush(u);
}

/* Tries the next resolved address; marks the endpoint failed when none are left. */
static void udp_dial(wt_udp *u)
{
    while (u->ai < u->n_addrs) {
        SOCKADDR_STORAGE ss = u->addrs[u->ai++];
        SOCKET s = udp_socket(ss.ss_family);
        if (s == INVALID_SOCKET)
            continue;
        if (WI(connect)(s, (SOCKADDR *)&ss, addr_len(&ss)) == 0) {
            u->io.s = s;
            u->ready = 1;
            if (u->sess && !u->sess->dead && u->sess->stage == S_CONNECTING)
                u->sess->stage = S_OPEN;
            udp_flush(u);
            return;
        }
        WI(closesocket)(s);
    }
    sess_dest_failed(u->sess, "cannot open a udp path to the destination");
}

static wt_udp *udp_new(wt_wkr *w, wt_sess *s, const char *host, int port, int timeout_sec)
{
    wt_udp *u = (wt_udp *)wt_alloc(sizeof *u);
    SOCKADDR_STORAGE ss;

    if (!u) {
        sess_destroy(s, "out of memory");
        return NULL;
    }
    u->w = w;
    u->sess = s;
    s->udp = u;                   /* from here on sess_destroy() looks after the object */
    u->to_dest = 1;
    u->timeout_sec = timeout_sec;
    u->deadline = now_ms() + WT_CONNECT_TIMEOUT_MS;
    u->idle_at = u->deadline;
    copy_text(u->dest, sizeof u->dest, host, strlen(host));
    u->dest_port = port;
    io_add(w, &u->io, IO_UDP, INVALID_SOCKET);
    if (ip_sockaddr(host, port, &ss)) {
        u->addrs[u->n_addrs++] = ss;
        udp_dial(u);
    } else {
        u->dns = dns_lookup(w, host, port);
        if (!u->dns)
            sess_dest_failed(s, "cannot start name resolution");
    }
    return u;
}

static void udp_tick(wt_udp *u, uint64_t now)
{
    wt_sess *s = u->sess;

    if (!s || s->dead)
        return;
    if (u->to_dest && !u->ready) {
        if (u->dns) {
            if (u->dns->done) {
                u->n_addrs = dns_take(u->dns, u->addrs, WT_MAX_ADDRS);
                dns_release(u->dns);
                u->dns = NULL;
                if (!u->n_addrs)
                    sess_dest_failed(s, "destination did not resolve");
                else
                    udp_dial(u);
            } else if (now >= u->deadline) {
                dns_release(u->dns);
                u->dns = NULL;
                sess_dest_failed(s, "name resolution timed out");
            }
        }
        return;
    }
    if (u->timeout_sec > 0 && s->stage == S_OPEN && now >= u->idle_at) {
        sess_destroy(s, "udp idle timeout");
        return;
    }
    u->io.poll_w = wb_len(&u->pend) > 0;
    u->io.poll_r = u->ready;
}

/* A datagram reached a -L udp listener or the SOCKS5 relay: find the session
   it belongs to, or open one. Sessions are keyed by client address and, for
   SOCKS5, by the destination the client named. */
static wt_sess *udp_listener_sess(wt_wkr *w, wt_ltun *lt, const SOCKADDR_STORAGE *peer,
                                  const char *host, int port, int is_socks)
{
    wt_sess *s;
    wt_udp *u;
    char pt[96];

    for (s = w->sess_head; s; s = s->next) {
        u = s->udp;
        if (s->kind != SESS_UDP || s->dead || s->lt != lt || !u || !u->has_peer)
            continue;
        if (!same_peer(&u->peer, peer))
            continue;
        if (is_socks && (u->socks_port != port || !wt_streq(u->socks_host, host)))
            continue;
        return s;
    }
    s = sess_new(w, SESS_UDP);
    u = s ? (wt_udp *)wt_alloc(sizeof *u) : NULL;
    if (!u) {
        if (s)
            sess_destroy(s, "out of memory");
        return NULL;
    }
    s->udp = u;
    s->lt = lt;
    u->w = w;
    u->sess = s;
    u->has_peer = 1;
    u->peer = *peer;
    u->relay = lt->relay;
    u->timeout_sec = lt->sp.timeout_sec;
    if (u->timeout_sec > 0)
        u->idle_at = now_ms() + (uint64_t)u->timeout_sec * 1000;
    if (is_socks) {
        u->is_socks = 1;
        copy_text(u->socks_host, sizeof u->socks_host, host, strlen(host));
        u->socks_port = port;
    }
    peer_text(peer, pt, sizeof pt);
    wt_snprintf(s->note, sizeof s->note, "udp %s:%d from %s", is_socks ? host : lt->sp.dest,
                is_socks ? port : lt->sp.dest_port, pt);
    s->counted = 1;
    lt->accepts++;
    lt->open++;
    lt_show(lt);
    sess_open_link(s, WT_P_UDP, lt->sp.timeout_sec, 0, NULL, NULL,
                   is_socks ? host : lt->sp.dest, is_socks ? port : lt->sp.dest_port);
    return s;
}

/* The TCP control connection of a SOCKS5 UDP ASSOCIATE ended. */
static void udp_ctl_closed(wt_tcp *t)
{
    wt_wkr *w = t->w;
    wt_sess *s = t->sess, *x;

    if (!s || s->dead)
        return;
    for (x = w->sess_head; x; x = x->next) {
        if (x->kind == SESS_UDP && x->lt == s->lt && x->udp && x->udp->has_peer && same_ip(&x->udp->peer, &t->peer))
            sess_destroy(x, "socks5 association closed");
    }
    sess_destroy(s, "socks5 association closed");
}

/* -------------------------------------------------------------- listeners */

/* accept() and recvfrom() drain whatever is pending; nothing here can block. */
static void listen_event(wt_io *io, short re)
{
    wt_listen *ls = (wt_listen *)io;
    wt_wkr *w = ls->w;
    wt_ltun *lt = ls->lt;

    if (!(re & POLLIN))
        return;
    for (;;) {
        SOCKADDR_STORAGE peer;
        int plen = sizeof peer;
        SOCKET c = WI(accept)(io->s, (SOCKADDR *)&peer, &plen);
        wt_tcp *t;
        wt_sess *s;

        if (c == INVALID_SOCKET)
            return;
        if (w->n_sess >= WT_MAX_SESSIONS) {
            WI(closesocket)(c);
            lt->failed++;
            continue;
        }
        t = (wt_tcp *)wt_alloc(sizeof *t);
        s = sess_new(w, SESS_TCP);
        if (!t || !s) {
            WI(closesocket)(c);
            wt_free(t);
            sess_destroy(s, "out of memory");
            continue;
        }
        tcp_tune(c);
        t->w = w;
        t->sess = s;
        t->accepted = 1;
        t->connected = 1;
        t->peer = peer;
        peer_text(&peer, t->peer_text, sizeof t->peer_text);
        io_add(w, &t->io, IO_TCP, c);
        s->tcp = t;
        s->lt = lt;
        lt->accepts++;
        lt_show(lt);
        if (lt->sp.type == WT_PROTO_SOCKS5 || lt->sp.type == WT_PROTO_HTTP) {
            if (lt->sp.login[0] && lt->sp.password[0]) {
                t->have_creds = 1;
                copy_text(t->login, sizeof t->login, lt->sp.login, strlen(lt->sp.login));
                copy_text(t->password, sizeof t->password, lt->sp.password, strlen(lt->sp.password));
                if (lt->sp.type == WT_PROTO_HTTP) {
                    char raw[160];
                    wt_snprintf(raw, sizeof raw, "%s:%s", t->login, t->password);
                    wt_b64_encode((const unsigned char *)raw, strlen(raw), t->auth_token, 0);
                }
            }
            t->hs_mode = lt->sp.type == WT_PROTO_SOCKS5 ? HS_SOCKS5 : HS_HTTP;
            /* upstream: 10s for the SOCKS5 handshake, header_read_timeout of 30s for the HTTP proxy */
            t->deadline = now_ms() + (t->hs_mode == HS_SOCKS5 ? 10000 : 30000);
            copy_text(s->note, sizeof s->note, t->peer_text, strlen(t->peer_text));
        } else {
            char pt[96];
            peer_text(&peer, pt, sizeof pt);
            wt_snprintf(s->note, sizeof s->note, "tcp %s:%d from %s", lt->sp.dest, lt->sp.dest_port, pt);
            sess_open_link(s, WT_P_TCP, 0, lt->sp.proxy_protocol, NULL, NULL, lt->sp.dest, lt->sp.dest_port);
        }
    }
}

static void udplisten_event(wt_io *io, short re)
{
    wt_listen *ls = (wt_listen *)io;
    wt_wkr *w = ls->w;
    wt_ltun *lt = ls->lt;
    int socks = lt->sp.type == WT_PROTO_SOCKS5;

    if (!(re & POLLIN))
        return;
    for (;;) {
        SOCKADDR_STORAGE peer;
        int plen = sizeof peer, n;
        wt_sess *s;

        n = WI(recvfrom)(io->s, (char *)g_w->tmp, WT_RAW_RCV, 0, (SOCKADDR *)&peer, &plen);
        if (n < 0)
            return;
        if (socks) {
            char host[256];
            int port;
            size_t hl;
            if (wt_socks_udp_parse(g_w->tmp, (size_t)n, host, sizeof host, &port, &hl) != 0)
                continue;
            s = udp_listener_sess(w, lt, &peer, host, port, 1);
            if (s)
                sess_to_remote(s, g_w->tmp + hl, (size_t)n - hl);
        } else {
            s = udp_listener_sess(w, lt, &peer, NULL, 0, 0);
            if (s)
                sess_to_remote(s, g_w->tmp, (size_t)n);
        }
    }
}

/* ------------------------------------------------------ reverse tunnels */

/* What is on the line right now: a visitor being served, a request the server
   is holding for the next one, or a request still on its way. */
enum { RTS_RECONNECT = 0, RTS_VISITOR, RTS_LISTENING, RTS_CONNECTING };

static int rt_state(wt_rtun *rt)
{
    if (!rt->await)
        return RTS_RECONNECT;
    if (rt->await->state == LS_OPEN)
        return RTS_VISITOR;
    if (rt->await->state == LS_HTTP)
        return RTS_LISTENING;    /* the server has the request and is waiting for a visitor */
    return RTS_CONNECTING;
}

static void rt_show(wt_rtun *rt)
{
    static const char *const name[] = { "reconnecting", "visitor connected", "listening", "connecting" };
    char spec[400];

    rt->shown = rt_state(rt);
    wt_spec_text(&rt->sp, 1, spec, sizeof spec);
    if (rt->rejected && !rt->visitors)
        wt_ctl_stat(g_w->ctl, rt->stat_idx, "%s | rejected by the server | %s", spec, rt->last_err);
    else
        wt_ctl_stat(g_w->ctl, rt->stat_idx, "%s | %s | visitors=%llu open=%d%s%s", spec,
                    name[rt->shown], rt->visitors, rt->open, rt->last_err[0] ? " | " : "", rt->last_err);
}

/* The server says nothing when it takes a request, so the line has to follow the
   pending request on its own or it would read "connecting" for as long as nobody
   visits. */
static void rt_refresh(wt_rtun *rt)
{
    if (rt_state(rt) != rt->shown)
        rt_show(rt);
}

static void lt_show(wt_ltun *lt)
{
    char spec[400];

    wt_spec_text(&lt->sp, 0, spec, sizeof spec);
    if (lt->failed)
        wt_ctl_stat(g_w->ctl, lt->stat_idx, "%s | listening | sessions=%llu open=%d failed=%llu%s%s", spec,
                    lt->accepts, lt->open, lt->failed, lt->last_err[0] ? " | " : "", lt->last_err);
    else
        wt_ctl_stat(g_w->ctl, lt->stat_idx, "%s | listening | sessions=%llu open=%d", spec, lt->accepts, lt->open);
}

/* The tunnel token's "p" claim for a reverse spec. */
static int rt_ptype(const wt_spec *sp)
{
    switch (sp->type) {
    case WT_PROTO_TCP: return WT_P_REVERSE_TCP;
    case WT_PROTO_UDP: return WT_P_REVERSE_UDP;
    case WT_PROTO_SOCKS5: return WT_P_REVERSE_SOCKS5;
    default: return WT_P_REVERSE_HTTP;
    }
}

/* An upgrade request that came to nothing before any visitor arrived. */
static void rt_awaiter_failed(wt_link *L)
{
    wt_rtun *rt = L->rt;
    uint64_t now = now_ms();

    if (rt->await == L)
        rt->await = NULL;
    L->io.dead = 1;
    if (L->status >= 400 && L->status < 502) {
        /* The server itself said no: backing off harder keeps a wrong path prefix
           from hammering the server once a second. */
        rt->rejected++;
        rt->delay_ms = WT_REJECT_DELAY_MS;
    } else {
        /* A connection that came to nothing, or a proxy or CDN in front of the server
           that stopped waiting for the 101 (502-504): routine, so ask again at once. */
        rt->failed++;
    }
    rt->retry_at = now + (uint64_t)rt->delay_ms;
    if (now - rt->last_log >= 60000 || !wt_streq(rt->last_err, L->err)) {
        copy_text(rt->last_err, sizeof rt->last_err, L->err, strlen(L->err));
        rt->last_log = now;
        if (!g_w->cfg.quiet) {
            char spec[400];
            wt_spec_text(&rt->sp, 1, spec, sizeof spec);
            WLOG("%s: %s; retrying in %d ms", spec, L->err, rt->delay_ms);
        }
    }
    rt_show(rt);
}

/* The server answered 101: a visitor is on the line. */
static void rt_on_visitor(wt_link *L)
{
    wt_wkr *w = L->w;
    wt_rtun *rt = L->rt;
    wt_jwt_dest d;
    wt_sess *s;
    const unsigned char *v;
    size_t vl;
    int dynamic = rt->sp.type == WT_PROTO_SOCKS5 || rt->sp.type == WT_PROTO_HTTP;

    memset(&d, 0, sizeof d);
    if (dynamic) {
        if (!ws_find_header(L->head, L->head_len, "Cookie", &v, &vl) ||
            wt_jwt_read_dest((const char *)v, vl, &d) < 0) {
            link_fail(L, "server sent no destination with the 101");
            return;
        }
    } else {
        d.is_udp = rt->sp.type == WT_PROTO_UDP;
        copy_text(d.host, sizeof d.host, rt->sp.dest, strlen(rt->sp.dest));
        d.port = rt->sp.dest_port;
        d.timeout_sec = rt->sp.timeout_sec;
    }
    s = sess_new(w, d.is_udp ? SESS_UDP : SESS_TCP);
    if (!s) {
        link_fail(L, "too many sessions");
        return;
    }
    s->rt = rt;
    s->lk = L;
    L->sess = s;
    rt->await = NULL;
    rt->retry_at = 0;
    rt->visitors++;
    rt->open++;
    s->counted = 1;
    rt->last_err[0] = 0;
    wt_snprintf(s->note, sizeof s->note, "%s %s:%d", d.is_udp ? "udp" : "tcp", d.host, d.port);
    if (d.is_udp)
        udp_new(w, s, d.host, d.port, d.timeout_sec);
    else
        tcp_connect_new(w, s, d.host, d.port);
    if (w->cfg.debug)
        WLOG("visitor: %s", s->note);
    rt_show(rt);
}

static void rt_ensure_awaiter(wt_wkr *w, wt_rtun *rt, uint64_t now)
{
    wt_link *L;
    const wt_spec *sp = &rt->sp;

    if (rt->await || now < rt->retry_at)
        return;
    L = link_new(w, rt);
    if (!L) {
        rt->retry_at = now + 1000;
        return;
    }
    L->ptype = rt_ptype(sp);
    L->ptimeout = sp->timeout_sec;
    L->pproxy = 0;
    copy_text(L->plogin, sizeof L->plogin, sp->login, strlen(sp->login));
    copy_text(L->ppass, sizeof L->ppass, sp->password, strlen(sp->password));
    wt_host_for_jwt(sp->bind, L->rhost, sizeof L->rhost);
    L->rport = sp->bind_port;
    L->reply_timeout_sec = w->cfg.reply_timeout_sec;
    rt->await = L;
    link_start(L);
    if (!L->io.dead)
        rt_show(rt);
}

/* ------------------------------------------------------------ local tunnels */

static int lt_start(wt_wkr *w, wt_ltun *lt, char *err, size_t ecap)
{
    const wt_spec *sp = &lt->sp;
    SOCKADDR_STORAGE ss;
    wt_listen *ls, *rl;
    SOCKET s, u;
    int len;

    if (!ip_sockaddr(sp->bind, sp->bind_port, &ss)) {
        wt_snprintf(err, ecap, "bad bind address %s:%d", sp->bind, sp->bind_port);
        return -1;
    }
    if (sp->type == WT_PROTO_UDP) {
        s = udp_socket(ss.ss_family);
        if (s == INVALID_SOCKET || WI(bind)(s, (SOCKADDR *)&ss, addr_len(&ss)) == SOCKET_ERROR) {
            if (s != INVALID_SOCKET)
                WI(closesocket)(s);
            wt_snprintf(err, ecap, "cannot bind udp %s:%d (in use?)", sp->bind, sp->bind_port);
            return -1;
        }
        ls = (wt_listen *)wt_alloc(sizeof *ls);
        if (!ls) {
            WI(closesocket)(s);
            wt_snprintf(err, ecap, "out of memory");
            return -1;
        }
        ls->w = w;
        ls->lt = lt;
        io_add(w, &ls->io, IO_UDPLISTEN, s);
        ls->io.poll_r = 1;
        lt->listen = lt->relay = &ls->io;
        return 0;
    }

    s = tcp_socket(ss.ss_family);
    if (s == INVALID_SOCKET || WI(bind)(s, (SOCKADDR *)&ss, addr_len(&ss)) == SOCKET_ERROR ||
        WI(listen)(s, 128) == SOCKET_ERROR) {
        int e = WI(WSAGetLastError)();
        if (s != INVALID_SOCKET)
            WI(closesocket)(s);
        wt_snprintf(err, ecap, "cannot listen on tcp %s:%d (wsa error %d; already in use?)", sp->bind, sp->bind_port, e);
        return -1;
    }
    ls = (wt_listen *)wt_alloc(sizeof *ls);
    if (!ls) {
        WI(closesocket)(s);
        wt_snprintf(err, ecap, "out of memory");
        return -1;
    }
    ls->w = w;
    ls->lt = lt;
    io_add(w, &ls->io, IO_LISTEN, s);
    ls->io.poll_r = 1;
    lt->listen = &ls->io;

    if (sp->type == WT_PROTO_SOCKS5) {
        /* The UDP relay shares the listener's address and port, as upstream binds it;
           fall back to any port when the UDP port is taken. */
        SOCKADDR_STORAGE any = ss;
        u = udp_socket(ss.ss_family);
        set_port(&any, 0);
        if (u == INVALID_SOCKET ||
            (WI(bind)(u, (SOCKADDR *)&ss, addr_len(&ss)) == SOCKET_ERROR &&
             WI(bind)(u, (SOCKADDR *)&any, addr_len(&any)) == SOCKET_ERROR)) {
            if (u != INVALID_SOCKET)
                WI(closesocket)(u);
            wt_snprintf(err, ecap, "cannot bind the udp relay on %s:%d", sp->bind, sp->bind_port);
            return -1;
        }
        len = addr_len(&ss);
        if (WI(getsockname)(u, (SOCKADDR *)&any, &len) == SOCKET_ERROR)
            lt->relay_port = sp->bind_port;
        else
            lt->relay_port = get_port(&any);
        rl = (wt_listen *)wt_alloc(sizeof *rl);
        if (!rl) {
            WI(closesocket)(u);
            wt_snprintf(err, ecap, "out of memory");
            return -1;
        }
        rl->w = w;
        rl->lt = lt;
        io_add(w, &rl->io, IO_UDPLISTEN, u);
        rl->io.poll_r = 1;
        lt->relay = &rl->io;
    }
    return 0;
}

/* ------------------------------------------------------------- event loop */

static void io_event(wt_io *io, short re)
{
    switch (io->type) {
    case IO_LINK: link_event(io, re); break;
    case IO_TCP: tcp_event(io, re); break;
    case IO_UDP: udp_event(io, re); break;
    case IO_LISTEN: listen_event(io, re); break;
    default: udplisten_event(io, re); break;
    }
}

/* How long the next poll may sleep: until the nearest deadline, capped so
   that nothing is ever noticed late by more than a second. */
static int next_timeout(wt_wkr *w, uint64_t now)
{
    uint64_t earliest = now + 1000;
    wt_io *io;
    wt_sess *s;
    int i;

    for (io = w->io_head; io; io = io->next) {
        if (io->dead)
            continue;
        switch (io->type) {
        case IO_LINK: {
            wt_link *L = (wt_link *)io;
            if (L->dns && !L->dns->done)
                earliest = now + 100;
            if (L->deadline && earliest > L->deadline)
                earliest = L->deadline;
            if (L->state == LS_OPEN && L->next_ping && earliest > L->next_ping)
                earliest = L->next_ping;
            break;
        }
        case IO_TCP: {
            wt_tcp *t = (wt_tcp *)io;
            if (t->dns && !t->dns->done)
                earliest = now + 100;
            if (t->deadline && earliest > t->deadline)
                earliest = t->deadline;
            break;
        }
        case IO_UDP: {
            wt_udp *u = (wt_udp *)io;
            if (u->dns && !u->dns->done)
                earliest = now + 100;
            if (u->to_dest && u->ready && u->timeout_sec > 0 && u->sess && u->sess->stage == S_OPEN && earliest > u->idle_at)
                earliest = u->idle_at;
            break;
        }
        default:
            break;
        }
    }
    for (s = w->sess_head; s; s = s->next) {
        if (s->dead)
            continue;
        if ((s->local_eof || s->stage == S_CLOSING) && earliest > s->close_at)
            earliest = s->close_at;
    }
    for (i = 0; i < w->n_rt; i++) {
        if (!w->rt[i].await && w->rt[i].retry_at && earliest > w->rt[i].retry_at)
            earliest = w->rt[i].retry_at;
    }
    if (earliest < now + 20)
        return 20;
    if (earliest > now + 1000)
        return 1000;
    return (int)(earliest - now);
}

/* Polls once and services every socket that reported an event. Objects freed
   during dispatch are only marked; wkr_sweep releases them. */
static void io_poll(wt_wkr *w, int timeout_ms)
{
    wt_io *io;
    int n = 0, i, rc;

    for (io = w->io_head; io; io = io->next) {
        if (io->dead || io->s == INVALID_SOCKET || (!io->poll_r && !io->poll_w))
            continue;
        if (n >= w->pcap) {
            int ncap = w->pcap ? w->pcap * 2 : 64;
            WSAPOLLFD *nf = (WSAPOLLFD *)wt_alloc((size_t)ncap * sizeof(WSAPOLLFD));
            wt_io **no = (wt_io **)wt_alloc((size_t)ncap * sizeof(wt_io *));
            if (!nf || !no) {
                wt_free(nf);
                wt_free(no);
                w->fatal = 1;
                copy_text(w->fatal_err, sizeof w->fatal_err, "out of memory", 13);
                return;
            }
            if (w->pcap) {
                memcpy(nf, w->pfds, (size_t)w->pcap * sizeof(WSAPOLLFD));
                memcpy(no, w->pobjs, (size_t)w->pcap * sizeof(wt_io *));
            }
            wt_free(w->pfds);
            wt_free(w->pobjs);
            w->pfds = nf;
            w->pobjs = no;
            w->pcap = ncap;
        }
        w->pfds[n].fd = io->s;
        w->pfds[n].events = (short)((io->poll_r ? POLLIN : 0) | (io->poll_w ? POLLOUT : 0));
        w->pfds[n].revents = 0;
        w->pobjs[n] = io;
        n++;
    }
    rc = WI(WSAPoll)(w->pfds, (ULONG)n, timeout_ms);
    if (rc == SOCKET_ERROR)
        return;
    for (i = 0; i < n; i++) {
        if (!w->pfds[i].revents)
            continue;
        io = w->pobjs[i];
        if (!io->dead)
            io_event(io, w->pfds[i].revents);
    }
}

static void wkr_sweep(wt_wkr *w)
{
    wt_sess *s = w->sess_head;
    wt_io *io;

    while (s) {
        wt_sess *next = s->next;
        if (s->dead) {
            if (s->prev)
                s->prev->next = s->next;
            else
                w->sess_head = s->next;
            if (s->next)
                s->next->prev = s->prev;
            else
                w->sess_tail = s->prev;
            w->n_sess--;
            if (s->counted) {
                if (s->rt) {
                    s->rt->open--;
                    rt_show(s->rt);
                } else if (s->lt) {
                    s->lt->open--;
                    lt_show(s->lt);
                }
            }
            wt_ctl_count(w->ctl, s->tx, s->rx);
            if (s->lk) {
                s->lk->sess = NULL;
                s->lk->io.dead = 1;
            }
            wt_free(s);
        }
        s = next;
    }

    io = w->io_head;
    while (io) {
        wt_io *next = io->next;
        if (io->dead) {
            io_unlink(w, io);
            if (io->s != INVALID_SOCKET)
                WI(closesocket)(io->s);
            switch (io->type) {
            case IO_LINK: {
                wt_link *L = (wt_link *)io;
                if (L->rt && L->rt->await == L)
                    L->rt->await = NULL;
                dns_release(L->dns);
                wt_tls_free(&L->tls);
                wb_free(&L->in_raw);
                wb_free(&L->out_raw);
                wb_free(&L->in_plain);
                wb_free(&L->out_plain);
                wt_free(L);
                break;
            }
            case IO_TCP: {
                wt_tcp *t = (wt_tcp *)io;
                dns_release(t->dns);
                wb_free(&t->outq);
                wb_free(&t->inq);
                wt_free(t);
                break;
            }
            case IO_UDP: {
                wt_udp *u = (wt_udp *)io;
                dns_release(u->dns);
                wb_free(&u->pend);
                wb_free(&u->back);
                wb_free(&u->frag);
                wt_free(u);
                break;
            }
            default:
                wt_free(io);
                break;
            }
        }
        io = next;
    }
}

static void wkr_tick(wt_wkr *w, uint64_t now)
{
    wt_sess *s;
    wt_io *io;
    int i;

    for (i = 0; i < w->n_rt; i++) {
        rt_ensure_awaiter(w, &w->rt[i], now);
        rt_refresh(&w->rt[i]);
    }
    for (s = w->sess_head; s; s = s->next)
        sess_tick(s, now);
    for (io = w->io_head; io; io = io->next) {
        wt_link *L;
        if (io->type != IO_LINK || io->dead)
            continue;
        L = (wt_link *)io;
        /* tcp_flush() may have drained a full destination queue since the last
           parse. Resume bytes already buffered instead of waiting for more TCP
           input, which might never arrive. */
        if ((L->state == LS_OPEN || L->state == LS_CLOSING) && wb_len(&L->in_plain))
            link_frames(L);
        /* links that are still waiting for a visitor belong to no session */
        if (!L->io.dead && !L->sess)
            link_tick(L, now);
    }
    dns_sweep(w);
}

static void wkr_shutdown(wt_wkr *w)
{
    wt_sess *s;
    wt_io *io;
    wt_dns *d = w->dns_head;

    for (s = w->sess_head; s; s = s->next)
        sess_destroy(s, NULL);
    for (io = w->io_head; io; io = io->next)
        io->dead = 1;
    wkr_sweep(w);
    /* No new lookups can be submitted once the main loop has exited. A callback
       still running on another thread executes from this private image and uses
       g_imp, so neither its entry nor the image may be released until it finishes. */
    while (d) {
        wt_dns *next = d->next;
        while (!d->done)
            WI(Sleep)(1);
        if (d->res)
            WI(FreeAddrInfoW)(d->res);
        wt_free(d);
        d = next;
    }
    w->dns_head = w->dns_tail = NULL;
    if (w->cred_ok)
        WI(FreeCredentialsHandle)(&w->cred);
    wt_free(w->pfds);
    wt_free(w->pobjs);
    wt_free(w->tmp);
    w->pfds = NULL;
    w->pobjs = NULL;
    w->tmp = NULL;
}

static void wkr_fatal(wt_wkr *w, const char *msg)
{
    if (!w->fatal) {
        copy_text(w->fatal_err, sizeof w->fatal_err, msg, strlen(msg));
        w->fatal = 1;
    }
}

void *wt_worker_main(wt_start *st)
{
    wt_wkr *w;
    void *block = st->block;
    wt_ctl *ctl = st->ctl;
    WSADATA wsa;
    char buf[512];
    int i, base, wsa_up = 0;

    /* st sits in the private block next to this code, so it is read in place
       and dies with the block. The config is far too large for the stack. */
    w = (wt_wkr *)wt_alloc(sizeof *w);
    if (!w) {
        wt_ctl_fail(ctl, "out of memory");
        wt_ctl_set_state(ctl, WT_STATE_EXITED_ERROR);
        WI(SetEvent)(ctl->done_event);
        return block;
    }
    g_w = w;
    w->ctl = ctl;
    memcpy(&w->cfg, &st->cfg, sizeof w->cfg);
#define CFG (w->cfg)

    w->tmp = (unsigned char *)wt_alloc(WT_RAW_RCV + WT_TMP_TAIL);
    if (!w->tmp || wt_rand_bytes(w->jwt_key, sizeof w->jwt_key) < 0) {
        wkr_fatal(w, "cannot get memory or randomness");
        goto out;
    }
    if (WI(WSAStartup)(MAKEWORD(2, 2), &wsa) != 0) {
        wkr_fatal(w, "WSAStartup failed");
        goto out;
    }
    wsa_up = 1;
    if (CFG.tls && wt_tls_cred_init(&w->cred) < 0) {
        wkr_fatal(w, "cannot acquire tls credentials (secur32)");
        goto out;
    }
    w->cred_ok = CFG.tls;

    base = CFG.retry_backoff_ms < 1000 ? CFG.retry_backoff_ms : 1000;
    w->n_lt = CFG.n_lt;
    for (i = 0; i < CFG.n_lt; i++) {
        w->lt[i].sp = CFG.lt[i];
        w->lt[i].stat_idx = i;
        if (lt_start(w, &w->lt[i], buf, sizeof buf) < 0) {
            wkr_fatal(w, buf);
            goto out;
        }
        lt_show(&w->lt[i]);
    }
    w->n_rt = CFG.n_rt;
    for (i = 0; i < CFG.n_rt; i++) {
        w->rt[i].sp = CFG.rt[i];
        w->rt[i].stat_idx = WT_MAX_TUNNELS + i;
        w->rt[i].delay_ms = base;
    }

    wt_args_summary(&CFG, buf, sizeof buf);
    if (!CFG.quiet)
        wt_ctl_log(ctl, "engine started: %s", buf);
    wt_ctl_set_state(ctl, WT_STATE_RUNNING);

    while (!ctl->stop && !w->fatal) {
        uint64_t now = now_ms();
        wkr_tick(w, now);
        wkr_sweep(w);
        if (!w->fatal)
            io_poll(w, next_timeout(w, now));
    }
    wt_ctl_set_state(ctl, w->fatal ? WT_STATE_EXITED_ERROR : WT_STATE_EXITED_STOP);
    if (w->fatal) {
        wt_ctl_log(ctl, "engine failed: %s", w->fatal_err);
    } else if (!CFG.quiet) {
        wt_ctl_log(ctl, "engine stopping (stop requested)");
    }

out:
    wkr_shutdown(w);
    if (w->fatal) {
        wt_ctl_set_state(ctl, WT_STATE_EXITED_ERROR);
        wt_ctl_fail(ctl, w->fatal_err);
    }
    if (wsa_up)
        WI(WSACleanup)();
    WI(SetEvent)(ctl->done_event);
    g_w = NULL;
    wt_free(w);
    return block;
#undef CFG
}
