/*
 * wt.h -- shared declarations for the wstunnel client BOF.
 *
 * Wire-compatible client for erebe/wstunnel over the WebSocket transport
 * (ws:// and wss://), covering every server from v10.0.0 through v11.x.
 *
 * Lifetime model: beacon frees the BOF image when go() returns, so the tunnel
 * engine never runs out of the original image. go() relocates a private copy
 * (see wt_persist.c) and the engine executes from that copy on a threadpool
 * worker. The engine therefore must not call the Beacon API after startup;
 * everything it needs to tell the operator goes through wt_ctl.
 *
 * No CRT. Every libc routine used is implemented in wt_libc.c, including the
 * memcpy/memset/memmove/memcmp/memchr/strlen names the compiler calls
 * implicitly. Every Win32 or Beacon call goes through the function table
 * declared in the imports block below.
 */
#ifndef WT_H
#define WT_H

#define _WIN32_WINNT 0x0601
#define WINVER 0x0601
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>
#include <bcrypt.h>
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include "beacon.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WT_VERSION "1.0.0"
#define WT_KV_KEY "darklab-wstunnel"
#define WT_MAX_TUNNELS 16

/* ------------------------------------------------------------------ imports */

/*
 * Every Win32 and Beacon function the object file needs, named exactly once.
 * Two things are built from these lists:
 *
 *   - the function table g_imp[], filled by wt_fill_imports() before an entry
 *     point does anything else. All code goes through it:
 *         WI(HeapAlloc)(heap, 0, size)
 *     Beacon resolves an import into a slot outside this image, and code
 *     reaches that slot with an instruction-relative reference. Such a
 *     reference is only right in the image beacon loaded: in the private copy
 *     the engine runs from (src/wt_persist.c) it would land somewhere else
 *     entirely. A table inside the image is copied with the code, so calls
 *     through it work in both. tools/coff_layout.py checks that the only
 *     instruction-relative references to imports are inside wt_fill_imports.
 *
 *   - the LIBRARY$Function declarations in wt_imports.c, the one file that is
 *     allowed to name an import directly. Their prototypes come from the SDK
 *     above, so they cannot drift, and beacon resolves them by name at load
 *     time (__imp_KERNEL32$HeapAlloc in the object file).
 */
#define WT_WIN_IMPORTS(X) \
    X(KERNEL32, HeapAlloc) X(KERNEL32, HeapReAlloc) X(KERNEL32, HeapFree) X(KERNEL32, GetProcessHeap) \
    X(KERNEL32, GetTickCount64) X(KERNEL32, GetSystemTimeAsFileTime) X(KERNEL32, GetLastError) \
    X(KERNEL32, Sleep) X(KERNEL32, MultiByteToWideChar) X(KERNEL32, CreateEventW) X(KERNEL32, SetEvent) \
    X(KERNEL32, WaitForSingleObject) X(KERNEL32, CloseHandle) X(KERNEL32, TrySubmitThreadpoolCallback) \
    X(KERNEL32, InitializeSRWLock) X(KERNEL32, AcquireSRWLockExclusive) X(KERNEL32, ReleaseSRWLockExclusive) \
    X(KERNEL32, VirtualAlloc) X(KERNEL32, VirtualProtect) X(KERNEL32, VirtualFree) \
    X(WS2_32, WSAStartup) X(WS2_32, WSACleanup) X(WS2_32, WSAGetLastError) X(WS2_32, WSASocketW) \
    X(WS2_32, closesocket) X(WS2_32, connect) X(WS2_32, send) X(WS2_32, recv) X(WS2_32, accept) \
    X(WS2_32, bind) X(WS2_32, listen) X(WS2_32, getsockname) X(WS2_32, getsockopt) X(WS2_32, setsockopt) \
    X(WS2_32, ioctlsocket) X(WS2_32, WSAIoctl) X(WS2_32, WSAPoll) X(WS2_32, recvfrom) X(WS2_32, WSASendTo) \
    X(WS2_32, GetAddrInfoW) X(WS2_32, FreeAddrInfoW) X(WS2_32, inet_ntop) X(WS2_32, inet_pton) \
    X(SECUR32, AcquireCredentialsHandleW) X(SECUR32, InitializeSecurityContextW) \
    X(SECUR32, QueryContextAttributesW) X(SECUR32, EncryptMessage) X(SECUR32, DecryptMessage) \
    X(SECUR32, ApplyControlToken) X(SECUR32, FreeContextBuffer) X(SECUR32, DeleteSecurityContext) \
    X(SECUR32, FreeCredentialsHandle) \
    X(CRYPT32, CertGetCertificateChain) X(CRYPT32, CertVerifyCertificateChainPolicy) \
    X(CRYPT32, CertFreeCertificateChain) X(CRYPT32, CertFreeCertificateContext) \
    X(BCRYPT, BCryptGenRandom)

#define WT_BEACON_IMPORTS(X) \
    X(BeaconOutput) X(BeaconPrintf) X(BeaconDataParse) X(BeaconDataInt) X(BeaconDataExtract) \
    X(BeaconAddValue) X(BeaconGetValue) X(BeaconRemoveValue)

#define WT_IMPORT_ENUM_(lib, fn) WI_##fn,
#define WT_IMPORT_ENUM_B_(fn) WI_##fn,
enum {
    WT_WIN_IMPORTS(WT_IMPORT_ENUM_)
    WT_BEACON_IMPORTS(WT_IMPORT_ENUM_B_)
    WI_N
};
#undef WT_IMPORT_ENUM_
#undef WT_IMPORT_ENUM_B_

extern void *g_imp[WI_N];
void wt_fill_imports(void);

/* WI(HeapAlloc)(...) calls HeapAlloc through the table. */
#define WI(fn) (*(__typeof__(fn) *)g_imp[WI_##fn])

/* ------------------------------------------------------------------ limits */

#define WT_TCP_CHUNK 0xF000       /* max payload of one binary frame carrying a TCP stream */
#define WT_UDP_MAX 0xFF00         /* max datagram payload; keeps the frame length in 16 bits */
#define WT_RAW_RCV 0x10000        /* bytes pulled from a socket per recv() */
#define WT_HWM (512 * 1024)       /* per-direction queued bytes at which reads pause */
#define WT_LWM (256 * 1024)       /* ... and resume */
#define WT_HEAD_MAX 16384         /* HTTP response / local proxy request head */
#define WT_HS_MAX 8192            /* local SOCKS5 or HTTP-proxy handshake buffer */
#define WT_MAX_ADDRS 4            /* addresses kept per DNS answer */

/* --------------------------------------------------------------------- cfg */

enum { WT_PROTO_TCP, WT_PROTO_UDP, WT_PROTO_SOCKS5, WT_PROTO_HTTP };

typedef struct {
    int type;                     /* WT_PROTO_* */
    char bind[64];                /* numeric IP, no brackets */
    int bind_port;
    int dest_port;
    char dest[256];               /* destination host (lower case) */
    int timeout_sec;              /* UDP idle timeout, 0 = none, -1 = null */
    char login[64], password[64]; /* SOCKS5 / HTTP-proxy credentials */
    int proxy_protocol;
} wt_spec;

typedef struct {
    int tls;                      /* wss */
    char host[256];               /* wstunnel server */
    int port;
    char path_prefix[128];
    char auth[512];               /* Authorization header value, empty = none */
    char host_header[320];        /* Host header, empty = derive */
    char extra_headers[1024];     /* raw "Name: value\r\n" lines */
    int ping_sec;                 /* 0 disables */
    int mask_frames;
    int verify_cert;
    char sni[256];                /* empty = server host */
    char proxy_host[256];
    int proxy_port;
    char proxy_user[128], proxy_pass[128];
    int retry_backoff_ms;         /* cap for reverse-tunnel reconnect backoff */
    int reply_timeout_sec;        /* reverse request deadline, upstream: 30 */
    int connect_timeout_sec;
    int udp_timeout_sec;          /* default for ?timeout_sec on local UDP/SOCKS */
    int debug;                    /* log from the worker via BeaconPrintf (lab only) */
    int quiet;
    wt_spec rt[WT_MAX_TUNNELS];
    int n_rt;
    wt_spec lt[WT_MAX_TUNNELS];
    int n_lt;
} wt_cfg;

/* ------------------------------------------------------------ control block */

enum {
    WT_STATE_INIT = 0,
    WT_STATE_STARTING,
    WT_STATE_RUNNING,
    WT_STATE_EXITING,
    WT_STATE_EXITED_ERROR,
    WT_STATE_EXITED_STOP
};

#define WT_LOG_LINES 48
#define WT_LOG_LINE 512          /* the first line repeats the whole command line */
#define WT_NSTAT (WT_MAX_TUNNELS * 2)
#define WT_STAT_LEN 512          /* a tunnel, its state and the last error */

typedef struct {
    volatile LONG stop;           /* set by the stop entry point */
    volatile LONG state;          /* WT_STATE_* */
    HANDLE done_event;            /* signaled once the worker has left the private copy */
    SRWLOCK lock;                 /* guards every field below */
    int debug;                    /* also print engine log lines from the worker (lab only) */
    uint64_t started_ms;          /* unix epoch ms */
    uint64_t tx_bytes, rx_bytes;
    int64_t sessions;
    char err[256];
    char lines[WT_NSTAT][WT_STAT_LEN];
    int n_lines;
    char log[WT_LOG_LINES][WT_LOG_LINE];
    volatile LONG log_idx;
    volatile LONG log_count;
} wt_ctl;

void wt_ctl_init(wt_ctl *ctl);
void wt_ctl_log(wt_ctl *ctl, const char *fmt, ...);
void wt_ctl_stat(wt_ctl *ctl, int idx, const char *fmt, ...);
void wt_ctl_count(wt_ctl *ctl, uint64_t tx, uint64_t rx);   /* one finished session */
void wt_ctl_fail(wt_ctl *ctl, const char *msg);              /* records why the engine died */
void wt_ctl_set_state(wt_ctl *ctl, LONG state);
/* Copies one status line out from under the lock. Returns its length, -1 when unset. */
int wt_ctl_line(wt_ctl *ctl, int idx, char *buf, size_t cap);

/* Engine startup handoff (see wt_persist.c for where this block lives). */
typedef struct wt_start wt_start;
typedef void *(__stdcall *wt_worker_fn)(wt_start *st);

struct wt_start {
    wt_worker_fn worker;          /* wt_worker_main, relocated into the copy */
    void *block;                  /* base of the private allocation; freed when the worker returns */
    wt_ctl *ctl;
    wt_cfg cfg;
};

/* Copies the image, relocates it and hands wt_worker_main to a threadpool
 * callback. Returns the private block, or NULL with err filled. */
void *wt_persist_spawn(wt_ctl *ctl, const wt_cfg *cfg, char *err, size_t err_cap);

/* ------------------------------------------------------------- wt_libc.c */

void *memcpy(void *d, const void *s, size_t n);
void *memmove(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);

int wt_streq(const char *a, const char *b);
int wt_streqi(const char *a, const char *b);
int wt_starts(const char *s, const char *prefix);
const char *wt_strchr(const char *s, int c);
size_t wt_snprintf(char *buf, size_t cap, const char *fmt, ...);
size_t wt_vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);
int wt_parse_u(const char *s, size_t n, unsigned long long *out);
int wt_parse_duration(const char *s, int *seconds);
int wt_parse_ip(const char *s, size_t n, SOCKADDR_STORAGE *out);
/* "host", "host:port" or "[v6]:port"; host is copied lower case */
int wt_parse_hostport(const char *s, size_t n, char *host, size_t hcap, int *port, int default_port);
/* Numeric form of an IP literal to its text form ("1.2.3.4", "::1") */
int wt_ip_to_text(const SOCKADDR *sa, char *out, size_t cap);
/* "[v6]" or "v4" in the form url::Host displays */
int wt_host_for_jwt(const char *host, char *out, size_t cap);
void wt_to_lower(char *s);
int wt_utf8_to_wide(const char *s, wchar_t *out, size_t cap);
int wt_rand_bytes(unsigned char *out, size_t n);
int wt_rand_u32(void);
uint64_t wt_now_ms(void);
uint64_t wt_epoch_ms(void);
void *wt_alloc(size_t n);
void wt_free(void *p);
void wt_sleep_ms(DWORD ms);

static inline uint16_t wt_be16(const unsigned char *p) { return (uint16_t)((p[0] << 8) | p[1]); }
/* Byte-order helpers of our own: the ws2_32 ones are DLL imports, which beacon cannot resolve. */
static inline u_short wt_htons(unsigned v) { return (u_short)((v << 8) | (v >> 8)); }
static inline unsigned wt_ntohs(u_short v) { return ((v >> 8) | (v << 8)) & 0xFFFF; }
static inline uint32_t wt_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void wt_put_be16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static inline void wt_put_be32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v;
}

/* ------------------------------------------------------------- wt_buf.c */

/* Contiguous FIFO: live bytes are p[off .. off+len). Never holds a file handle. */
typedef struct {
    unsigned char *p;
    size_t cap, off, len;
} wt_buf;

void wb_init(wt_buf *b);
void wb_free(wt_buf *b);
size_t wb_len(const wt_buf *b);
unsigned char *wb_data(const wt_buf *b);
int wb_reserve(wt_buf *b, size_t extra);   /* make room for extra more bytes; -1 on OOM */
int wb_put(wt_buf *b, const void *src, size_t n);
void wb_consume(wt_buf *b, size_t n);
void wb_reset(wt_buf *b);

/* ----------------------------------------------------------- wt_crypto.c */

void wt_sha1(const void *msg, size_t len, unsigned char out[20]);
void wt_sha256(const void *msg, size_t len, unsigned char out[32]);
void wt_hmac_sha256(const void *key, size_t key_len, const void *msg, size_t msg_len, unsigned char out[32]);
/* url=0 -> standard alphabet with padding; url=1 -> URL alphabet, no padding */
size_t wt_b64_encode(const unsigned char *in, size_t n, char *out, int url);
/* returns byte count, or -1. Tolerates a missing tail and either alphabet. */
int wt_b64_decode(const char *in, size_t n, unsigned char *out, size_t cap);
void wt_uuid_v7(char out[37]);
int wt_ws_accept(const char *key, char out[29]);

/* ------------------------------------------------------------- wt_json.c */

typedef struct {
    const char *s;
    size_t n;   /* raw extent; strings keep their quotes */
    int type;   /* 'o' 'a' 's' 'n' 't' 'f' 'z' */
} wt_jval;

int wt_json_value(const char *buf, size_t len, size_t *pos, wt_jval *v);
int wt_json_get(const char *buf, size_t len, const wt_jval *obj, const char *key, wt_jval *out);
int wt_json_string(const char *buf, const wt_jval *v, char *out, size_t cap);
int wt_json_int(const char *buf, const wt_jval *v, long long *out);

/* -------------------------------------------------------------- wt_jwt.c */

enum {
    WT_P_TCP,
    WT_P_UDP,
    WT_P_REVERSE_TCP,
    WT_P_REVERSE_UDP,
    WT_P_REVERSE_SOCKS5,
    WT_P_REVERSE_HTTP
};

size_t wt_p_json(char *out, size_t cap, int ptype, int timeout_sec, int proxy_protocol, const char *login, const char *password);
/* id may be NULL: a fresh UUID v7 is generated. Returns length, or 0 on overflow. */
size_t wt_jwt_build(char *out, size_t cap, const char *id, int ptype, int timeout_sec, int proxy_protocol,
                    const char *login, const char *password, const char *host, int port, const unsigned char key[16]);

typedef struct {
    int has_dest;                 /* the token carried a destination */
    int is_udp;
    int port;
    int timeout_sec;
    char host[256];
} wt_jwt_dest;

/* Reads the destination out of the JWT the server returns in the Cookie header. */
int wt_jwt_read_dest(const char *jwt, size_t n, wt_jwt_dest *out);

/* ------------------------------------------------------------- wt_args.c */

/* wt_args_parse: 0 = ok, -1 = error (err filled), WT_ARGS_HELP = print usage */
#define WT_ARGS_HELP (-2)
int wt_args_parse(const char *cmdline, wt_cfg *cfg, char *err, size_t err_cap);
void wt_args_usage(char *buf, size_t cap);
void wt_args_summary(const wt_cfg *cfg, char *buf, size_t cap);
/* "-R socks5://0.0.0.0:1080" in the spelling the operator typed */
size_t wt_spec_text(const wt_spec *sp, int reverse, char *buf, size_t cap);

/* -------------------------------------------------------------- wt_tls.c */

typedef struct {
    CredHandle cred;
    int have_ctx;
    CtxtHandle ctx;
    ULONG flags;
    int first_done;
    SecPkgContext_StreamSizes sizes;
    unsigned char *rec;           /* cbHeader + cbMaximumMessage + cbTrailer */
    wchar_t target[512];
    ULONG attr;
    TimeStamp expiry;
} wt_tls;

int wt_tls_cred_init(CredHandle *cred);
int wt_tls_init(wt_tls *t, CredHandle *cred, const char *server_name);
void wt_tls_free(wt_tls *t);
/* 1 = handshake complete, 0 = needs more input, -1 = fatal (err filled) */
int wt_tls_handshake(wt_tls *t, wt_buf *in, wt_buf *out, char *err, size_t err_cap);
/* 1 = peer sent close_notify, 0 = ok, -1 = fatal */
int wt_tls_decrypt(wt_tls *t, wt_buf *in, wt_buf *out, char *err, size_t err_cap);
int wt_tls_encrypt(wt_tls *t, const void *data, size_t len, wt_buf *out);
/* Queues a close_notify record. */
void wt_tls_shutdown(wt_tls *t, wt_buf *out);
int wt_tls_verify(wt_tls *t, const char *host, char *err, size_t err_cap);

/* ---------------------------------------------------------- wt_engine.c */

/* Runs the tunnel engine until the stop flag is set. Returns st->block, which
 * the caller frees once this function has returned out of the private copy. */
void *wt_worker_main(wt_start *st);

/* --------------------------------------------------------------- wt_ws.c */

#define WS_CONT 0x0
#define WS_TEXT 0x1
#define WS_BINARY 0x2
#define WS_CLOSE 0x8
#define WS_PING 0x9
#define WS_PONG 0xA

void ws_put_frame(wt_buf *out, int opcode, const void *payload, size_t len, int masked);
void ws_put_close(wt_buf *out, int code, int masked);
int ws_check_accept(const char *key, const unsigned char *accept, size_t accept_len);
/* Case-insensitive header lookup inside a response head. 1 = found. */
int ws_find_header(const unsigned char *head, size_t n, const char *name, const unsigned char **val, size_t *vlen);
/* Parses the status line. head must be terminated by CRLFCRLF. */
int ws_status_code(const unsigned char *head, size_t n);

/* ----------------------------------------------------------- wt_socks5.c */

typedef struct {
    int stage;                    /* 0 greeting, 1 request, 2 done, 3 no acceptable method, 4 user/pass expected, 5 user/pass read */
    int method;                   /* 0x00 none, 0x02 user/pass */
    int up_ok;                    /* the RFC 1929 user/password exchange succeeded */
    int cmd;                      /* 1 = CONNECT, 3 = UDP ASSOCIATE */
    int atyp;                     /* 1 = IPv4, 3 = domain, 4 = IPv6 */
    char host[256];
    int port;
    size_t consumed;              /* bytes of p the last call used: greeting, user/password, or request */
} wt_socks_req;

/*
 * Each call resumes where the last one stopped; the caller consumes
 * `consumed` after every call. With credentials (login and password) the
 * greeting selects method 0x02 and the RFC 1929 exchange is verified against
 * them before the request is read.
 * Returns 1 when the caller must act (stage 2, 3 or 5), 0 when more bytes are
 * needed, -1 when malformed.
 */
int wt_socks5_parse(const unsigned char *p, size_t n, const char *login, const char *password, wt_socks_req *req);
void wt_socks_reply(unsigned char *out, size_t *n, int rep, int atyp, const unsigned char *addr, int port);
void wt_socks_method_reply(unsigned char out[2], int method);

typedef struct {
    int is_connect;
    char host[256];
    int port;
    int auth_ok;
    size_t head_len;              /* bytes up to and including the final CRLFCRLF */
    int bad;
} wt_http_req;

/* 1 = complete, 0 = need more bytes, -1 = not a proxy request we can serve */
int wt_httpproxy_parse(const unsigned char *p, size_t n, const char *auth_token, wt_http_req *req);

/* SOCKS5 datagram relay header (RFC 1928 section 7) */
int wt_socks_udp_parse(const unsigned char *p, size_t n, char *host, size_t hcap, int *port, size_t *hdr_len);
/* host is the destination exactly as the visitor named it (domain stays a name) */
int wt_socks_udp_build(unsigned char *out, size_t cap, const char *host, int port);

#ifdef __cplusplus
}
#endif
#endif /* WT_H */
