/*
 * wt_args.c -- command line for the BOF, in wstunnel's own dialect.
 *
 * The operator hands go() one string: the upstream client command line minus
 * the leading "wstunnel client". Tunnel specs follow upstream's grammar
 * (config.rs: parse_tunnel_arg / parse_local_bind / parse_tunnel_dest) so
 * that a line which works against the real client works here.
 *
 * Options upstream has that make no sense in-process (DNS resolver choice,
 * connection pool, socket marks, client certificates, ECH) are accepted and
 * ignored, so an existing command line does not have to be edited.
 */
#include "wt.h"

#define WT_MAX_ARGS 64
#define WT_MAX_CMDLINE 4096

static int fail(char *err, size_t cap, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    wt_vsnprintf(err, cap, fmt, ap);
    va_end(ap);
    return -1;
}

static void copy_str(char *dst, size_t cap, const char *src, size_t n)
{
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
}

static const char *find(const char *hay, size_t hn, const char *needle)
{
    size_t nn = strlen(needle), i;

    if (nn == 0 || nn > hn)
        return NULL;
    for (i = 0; i + nn <= hn; i++)
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nn) == 0)
            return hay + i;
    return NULL;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decoding for ?login=/&password= values, as url::Url::query_pairs does. */
static int url_decode(const char *src, size_t n, char *dst, size_t cap)
{
    size_t i, o = 0;

    for (i = 0; i < n; i++) {
        int c = (unsigned char)src[i];
        if (c == '%' && i + 2 < n && hexval(src[i + 1]) >= 0 && hexval(src[i + 2]) >= 0) {
            c = hexval(src[i + 1]) * 16 + hexval(src[i + 2]);
            i += 2;
        } else if (c == '+') {
            c = ' ';
        }
        if (o + 1 >= cap)
            return -1;
        dst[o++] = (char)c;
    }
    dst[o] = 0;
    return 0;
}

static int parse_query(const char *q, size_t n, wt_spec *sp, const char *spec, char *err, size_t ecap)
{
    size_t i = 0;

    while (i < n) {
        size_t ks = i, ke, vs, ve;
        const char *k, *v;

        while (i < n && q[i] != '=' && q[i] != '&')
            i++;
        ke = i;
        vs = ve = ke;
        if (i < n && q[i] == '=') {
            i++;
            vs = i;
            while (i < n && q[i] != '&')
                i++;
            ve = i;
        }
        if (i < n)
            i++;
        k = q + ks;
        v = q + vs;
        if (ke - ks == 11 && !memcmp(k, "timeout_sec", 11)) {
            unsigned long long u;
            if (wt_parse_u(v, ve - vs, &u) < 0 || u > 86400)
                return fail(err, ecap, "bad timeout_sec in '%s'", spec);
            sp->timeout_sec = (int)u;
        } else if (ke - ks == 5 && !memcmp(k, "login", 5)) {
            if (vs == ve || url_decode(v, ve - vs, sp->login, sizeof sp->login) < 0)
                return fail(err, ecap, "login missing or too long in '%s'", spec);
        } else if (ke - ks == 8 && !memcmp(k, "password", 8)) {
            if (vs == ve || url_decode(v, ve - vs, sp->password, sizeof sp->password) < 0)
                return fail(err, ecap, "password missing or too long in '%s'", spec);
        } else if (ke - ks == 14 && !memcmp(k, "proxy_protocol", 14)) {
            sp->proxy_protocol = 1;
        } else {
            return fail(err, ecap, "unknown option '%.*s' in '%s' (timeout_sec, login, password, proxy_protocol)",
                        (int)(ke - ks), k, spec);
        }
    }
    return 0;
}

/*
 * proto://[BIND:]PORT[:HOST:PORT][?options]
 * BIND is "[v6]", or an IPv4 literal when the text opens with one; anything
 * else falls back to 127.0.0.1, as upstream does.
 */
static int parse_spec(const char *spec, wt_spec *sp, const wt_cfg *cfg, char *err, size_t ecap)
{
    size_t n = strlen(spec), plen, rem;
    const char *sep = find(spec, n, "://"), *proto, *p, *colon, *close, *qm, *dsep, *dq;
    unsigned long long port;
    SOCKADDR_STORAGE ss;

    if (!sep)
        return fail(err, ecap, "cannot parse protocol from '%s' (expected tcp://, udp://, socks5:// or http://)", spec);
    plen = (size_t)(sep - spec);
    proto = spec;
    p = sep + 3;
    rem = n - plen - 3;

    memset(sp, 0, sizeof *sp);
    copy_str(sp->bind, sizeof sp->bind, "127.0.0.1", 9);
    sp->timeout_sec = cfg->udp_timeout_sec;

    if (rem && p[0] == '[') {
        close = memchr(p, ']', rem);
        if (!close || !wt_parse_ip(p + 1, (size_t)(close - p) - 1, &ss) || ss.ss_family != AF_INET6)
            return fail(err, ecap, "cannot parse IPv6 bind from '%s'", spec);
        copy_str(sp->bind, sizeof sp->bind, p + 1, (size_t)(close - p) - 1);
        rem -= (size_t)(close - p) + 1;
        p = close + 1;
    } else {
        colon = rem ? memchr(p, ':', rem) : NULL;
        if (colon && wt_parse_ip(p, (size_t)(colon - p), &ss) && ss.ss_family == AF_INET) {
            copy_str(sp->bind, sizeof sp->bind, p, (size_t)(colon - p));
            rem -= (size_t)(colon - p) + 1;
            p = colon + 1;
        }
    }
    while (rem && *p == ':') {
        p++;
        rem--;
    }

    /* bind port runs to the first ':' or '?' */
    qm = rem ? memchr(p, '?', rem) : NULL;
    colon = rem ? memchr(p, ':', rem) : NULL;
    dsep = (qm && (!colon || qm < colon)) ? qm : colon;
    if (wt_parse_u(p, dsep ? (size_t)(dsep - p) : rem, &port) < 0)
        return fail(err, ecap, "cannot parse bind port from '%s'", spec);
    if (port == 0 || port > 65535)
        return fail(err, ecap, "bind port out of range in '%s'", spec);
    sp->bind_port = (int)port;
    if (dsep) {
        rem -= (size_t)(dsep - p) + 1;
        p = dsep + 1;
    } else {
        rem = 0;
    }

    if (plen == 6 && !memcmp(proto, "socks5", 6)) {
        sp->type = WT_PROTO_SOCKS5;
        return parse_query(p, rem, sp, spec, err, ecap);
    }
    if (plen == 4 && !memcmp(proto, "http", 4)) {
        sp->type = WT_PROTO_HTTP;
        return parse_query(p, rem, sp, spec, err, ecap);
    }
    if (plen == 3 && (!memcmp(proto, "tcp", 3) || !memcmp(proto, "udp", 3))) {
        sp->type = proto[0] == 't' ? WT_PROTO_TCP : WT_PROTO_UDP;
        if (sp->type == WT_PROTO_TCP)
            sp->timeout_sec = 0;
        dq = rem ? memchr(p, '?', rem) : NULL;
        if (wt_parse_hostport(p, dq ? (size_t)(dq - p) : rem, sp->dest, sizeof sp->dest, &sp->dest_port, -1) < 0)
            return fail(err, ecap, "cannot parse destination from '%s' (expected HOST:PORT)", spec);
        if (dq && parse_query(dq + 1, rem - (size_t)(dq - p) - 1, sp, spec, err, ecap) < 0)
            return -1;
        return 0;
    }
    return fail(err, ecap, "unsupported tunnel protocol in '%s' (this BOF does tcp, udp, socks5 and http)", spec);
}

static int parse_server(const char *url, wt_cfg *cfg, char *err, size_t ecap)
{
    size_t n = strlen(url), sl;
    const char *sep = find(url, n, "://"), *rest, *slash;
    int defport = 0;

    if (!sep)
        return fail(err, ecap, "server address '%s' has no scheme (ws:// or wss://)", url);
    sl = (size_t)(sep - url);
    if (sl == 2 && !memcmp(url, "ws", 2)) { cfg->tls = 0; defport = 80; }
    else if (sl == 3 && !memcmp(url, "wss", 3)) { cfg->tls = 1; defport = 443; }
    else if (sl == 4 && !memcmp(url, "http", 4)) { cfg->tls = 0; defport = 80; }
    else if (sl == 5 && !memcmp(url, "https", 5)) { cfg->tls = 1; defport = 443; }
    else return fail(err, ecap, "scheme '%.*s://' is not supported here (ws, wss; http/https map to the websocket transport; wts/QUIC is not)",
                     (int)sl, url);

    rest = sep + 3;
    n -= sl + 3;
    slash = memchr(rest, '/', n);
    if (slash)
        n = (size_t)(slash - rest);
    if (wt_parse_hostport(rest, n, cfg->host, sizeof cfg->host, &cfg->port, defport) < 0 || !cfg->host[0])
        return fail(err, ecap, "cannot parse server host from '%s'", url);

    /* Host header: bare host unless the port is non-default (url::Host prints IPv6 in brackets). */
    if (wt_host_for_jwt(cfg->host, cfg->host_header, sizeof cfg->host_header) < 0)
        return -1;
    if (cfg->port != defport) {
        char hb[320];
        memcpy(hb, cfg->host_header, strlen(cfg->host_header) + 1);
        wt_snprintf(cfg->host_header, sizeof cfg->host_header, "%s:%d", hb, cfg->port);
    }
    return 0;
}

/* Matches -s, -sVALUE, -s=VALUE, --long and --long=VALUE. *inline_val holds VALUE when attached. */
static int match_opt(const char *a, char shorto, const char *longo, const char **inline_val)
{
    *inline_val = NULL;
    if (a[0] == '-' && a[1] != '-') {
        if (!shorto || a[1] != shorto)
            return 0;
        if (a[2] == 0)
            return 1;
        if (a[2] == '=')
            *inline_val = a + 3;
        else
            *inline_val = a + 2;
        return 1;
    }
    if (a[0] == '-' && a[1] == '-' && longo) {
        size_t al = strlen(a), ll = strlen(longo);
        if (al >= ll + 2 && !memcmp(a + 2, longo, ll)) {
            if (a[2 + ll] == 0)
                return 1;
            if (a[2 + ll] == '=') {
                *inline_val = a + 3 + ll;
                return 1;
            }
        }
    }
    return 0;
}

/* Upstream options that are meaningless in-process; each entry says whether it swallows a value. */
static const struct { const char *name; int takes_value; } wt_ignored[] = {
    { "connection-min-idle", 1 }, { "connection-retry-max-backoff", 1 }, { "dns-resolver", 1 },
    { "dns-resolver-prefer-ipv4", 0 }, { "socket-so-mark", 1 }, { "tls-sni-disable", 0 },
    { "tls-certificate", 1 }, { "tls-private-key", 1 }, { "tls-ech-enable", 0 }
};

static int parse_proxy(const char *v, wt_cfg *cfg, char *err, size_t ecap)
{
    size_t n = strlen(v);
    const char *at, *pc, *sep;

    if (n > 7 && !memcmp(v, "http://", 7)) {
        v += 7;
        n -= 7;
    }
    at = memchr(v, '@', n);
    if (at) {
        pc = memchr(v, ':', (size_t)(at - v));
        copy_str(cfg->proxy_user, sizeof cfg->proxy_user, v, pc ? (size_t)(pc - v) : (size_t)(at - v));
        if (pc)
            copy_str(cfg->proxy_pass, sizeof cfg->proxy_pass, pc + 1, (size_t)(at - pc) - 1);
        n -= (size_t)(at - v) + 1;
        v = at + 1;
    }
    sep = find(v, n, "/");
    if (sep)
        n = (size_t)(sep - v);
    if (wt_parse_hostport(v, n, cfg->proxy_host, sizeof cfg->proxy_host, &cfg->proxy_port, 80) < 0)
        return fail(err,  ecap, "cannot parse http proxy '%s' (expected [USER:PASS@]HOST:PORT)", v);
    return 0;
}

static int add_header(wt_cfg *cfg, const char *text, char *err, size_t ecap)
{
    const char *c = wt_strchr(text, ':');
    size_t n, cur;

    if (!c)
        return fail(err, ecap, "http header '%s' is not 'Name: value'", text);
    if (wt_strchr(text, '\r') || wt_strchr(text, '\n'))
        return fail(err, ecap, "http header '%s' contains a line break", text);
    if (c - text == 4 && ((text[0] | 32) == 'h') && ((text[1] | 32) == 'o') && ((text[2] | 32) == 's') && ((text[3] | 32) == 't')) {
        const char *val = c + 1;
        while (*val == ' ' || *val == '\t')
            val++;
        copy_str(cfg->host_header, sizeof cfg->host_header, val, strlen(val));
        return 0;
    }
    n = strlen(text);
    while (*text == ' ' || *text == '\t') {
        text++;
        n--;
    }
    cur = strlen(cfg->extra_headers);
    if (cur + n + 3 >= sizeof cfg->extra_headers)
        return fail(err, ecap, "too many http headers");
    wt_snprintf(cfg->extra_headers + cur, sizeof cfg->extra_headers - cur, "%s\r\n", text);
    return 0;
}

static int tokenize(const char *cmdline, const char **argv, int max, char **pool_out)
{
    char *copy = (char *)wt_alloc(strlen(cmdline) + 1), *out = copy;
    const char *p = cmdline;
    int argc = 0;

    if (!copy)
        return -1;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        if (argc >= max) {
            wt_free(copy);
            return -2;
        }
        argv[argc++] = out;
        if (*p == '"' || *p == '\'') {
            char quote = *p++;
            while (*p && *p != quote) {
                if (quote == '"' && *p == '\\' && p[1] == '"')
                    p++;
                *out++ = *p++;
            }
            if (*p == quote)
                p++;
        } else {
            while (*p && *p != ' ' && *p != '\t')
                *out++ = *p++;
        }
        *out++ = 0;
    }
    *pool_out = copy;
    return argc;
}

int wt_args_parse(const char *cmdline, wt_cfg *cfg, char *err, size_t err_cap)
{
    const char *argv[WT_MAX_ARGS];
    char *pool = NULL;
    const char *v, *iv;
    int argc, i, have_server = 0, tmpi, rc = -1;

    if (!cmdline)
        cmdline = "";
    if (strlen(cmdline) >= WT_MAX_CMDLINE)
        return fail(err, err_cap, "command line too long");

    memset(cfg, 0, sizeof *cfg);
    copy_str(cfg->path_prefix, sizeof cfg->path_prefix, "v1", 2);
    cfg->ping_sec = 30;
    cfg->retry_backoff_ms = 1000;
    cfg->reply_timeout_sec = 30;
    cfg->connect_timeout_sec = 10;
    cfg->udp_timeout_sec = 30;

    argc = tokenize(cmdline, argv, WT_MAX_ARGS, &pool);
    if (argc == -1)
        return fail(err, err_cap, "out of memory");
    if (argc == -2)
        return fail(err, err_cap, "too many arguments");
    if (!argc) {
        /* nothing typed at all: the operator wants the syntax, not an error */
        wt_free(pool);
        return WT_ARGS_HELP;
    }

#define VALUE() (iv ? iv : (i + 1 < argc ? argv[++i] : NULL))
#define NEED(cond, ...) do { if (!(cond)) { fail(err, err_cap, ##__VA_ARGS__); goto out; } } while (0)

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];

        if (a[0] != '-') {
            if (!have_server && (wt_streq(a, "wstunnel") || wt_streq(a, "client")))
                continue;
            NEED(!have_server, "unexpected argument '%s'", a);
            if (parse_server(a, cfg, err, err_cap) < 0)
                goto out;
            have_server = 1;
            continue;
        }
        if (match_opt(a, 'L', "local-to-remote", &iv) || match_opt(a, 'R', "remote-to-local", &iv)) {
            int rev = (a[1] == 'R') || (a[1] == '-' && a[2] == 'r');
            wt_spec *dst;
            v = VALUE();
            NEED(v != NULL, "%s needs a tunnel spec", a);
            NEED(cfg->n_lt + cfg->n_rt < WT_MAX_TUNNELS, "at most %d tunnels are supported", WT_MAX_TUNNELS);
            dst = rev ? &cfg->rt[cfg->n_rt] : &cfg->lt[cfg->n_lt];
            if (parse_spec(v, dst, cfg, err, err_cap) < 0)
                goto out;
            if (rev) cfg->n_rt++;
            else cfg->n_lt++;
        } else if (match_opt(a, 'P', "http-upgrade-path-prefix", &iv)) {
            v = VALUE();
            NEED(v && v[0] && !wt_strchr(v, '/') && !wt_strchr(v, ' ') && strlen(v) < sizeof cfg->path_prefix,
                  "--http-upgrade-path-prefix needs a value without '/' or spaces");
            copy_str(cfg->path_prefix, sizeof cfg->path_prefix, v, strlen(v));
        } else if (match_opt(a, 0, "http-upgrade-credentials", &iv)) {
            char b64[384];
            v = VALUE();
            NEED(v && v[0] && strlen(v) <= 200, "--http-upgrade-credentials needs USER[:PASS]");
            wt_b64_encode((const unsigned char *)v, strlen(v), b64, 0);
            wt_snprintf(cfg->auth, sizeof cfg->auth, "Basic %s", b64);
        } else if (match_opt(a, 'H', "http-headers", &iv)) {
            v = VALUE();
            NEED(v != NULL, "--http-headers needs 'Name: value'");
            if (add_header(cfg, v, err, err_cap) < 0)
                goto out;
        } else if (match_opt(a, 0, "websocket-ping-frequency", &iv)) {
            v = VALUE();
            NEED(v && wt_parse_duration(v, &tmpi) == 0 && tmpi <= 86400, "--websocket-ping-frequency needs a duration such as 30s");
            cfg->ping_sec = tmpi;
        } else if (match_opt(a, 0, "websocket-mask-frame", &iv)) {
            cfg->mask_frames = !(iv && wt_streq(iv, "false"));
        } else if (match_opt(a, 0, "tls-verify-certificate", &iv)) {
            cfg->verify_cert = !(iv && wt_streq(iv, "false"));
        } else if (match_opt(a, 0, "tls-sni-override", &iv)) {
            v = VALUE();
            NEED(v && v[0] && strlen(v) < sizeof cfg->sni, "--tls-sni-override needs a host name");
            copy_str(cfg->sni, sizeof cfg->sni, v, strlen(v));
            wt_to_lower(cfg->sni);
        } else if (match_opt(a, 'p', "http-proxy", &iv)) {
            v = VALUE();
            NEED(v != NULL, "--http-proxy needs [USER:PASS@]HOST:PORT");
            if (parse_proxy(v, cfg, err, err_cap) < 0)
                goto out;
        } else if (match_opt(a, 0, "reverse-tunnel-connection-retry-max-backoff", &iv)) {
            v = VALUE();
            NEED(v && wt_parse_duration(v, &tmpi) == 0 && tmpi <= 3600, "--reverse-tunnel-connection-retry-max-backoff needs a duration");
            cfg->retry_backoff_ms = tmpi * 1000;
            if (cfg->retry_backoff_ms < 250)
                cfg->retry_backoff_ms = 250;
        } else if (match_opt(a, 0, "http-proxy-login", &iv)) {
            v = VALUE();
            NEED(v != NULL, "%s needs a value", a);
            copy_str(cfg->proxy_user, sizeof cfg->proxy_user, v, strlen(v));
        } else if (match_opt(a, 0, "http-proxy-password", &iv)) {
            v = VALUE();
            NEED(v != NULL, "%s needs a value", a);
            copy_str(cfg->proxy_pass, sizeof cfg->proxy_pass, v, strlen(v));
        } else if (match_opt(a, 0, "debug", &iv)) {
            cfg->debug = !(iv && wt_streq(iv, "false"));
        } else if (match_opt(a, 0, "quiet", &iv)) {
            cfg->quiet = !(iv && wt_streq(iv, "false"));
        } else if (match_opt(a, 'h', "help", &iv)) {
            rc = WT_ARGS_HELP;
            goto out;
        } else {
            size_t k;
            int hit = 0;
            for (k = 0; k < sizeof wt_ignored / sizeof wt_ignored[0]; k++) {
                if (match_opt(a, 0, wt_ignored[k].name, &iv)) {
                    if (!iv && wt_ignored[k].takes_value && i + 1 < argc && argv[i + 1][0] != '-')
                        i++;
                    hit = 1;
                    break;
                }
            }
            if (!hit) {
                fail(err, err_cap, "unknown option '%s'", a);
                goto out;
            }
        }
    }

    NEED(have_server, "no wstunnel server given (ws:// or wss://host[:port])");
    NEED(cfg->n_rt + cfg->n_lt > 0, "no tunnel given (-L or -R)");
    for (i = 0; i < cfg->n_rt + cfg->n_lt; i++) {
        const wt_spec *sp = i < cfg->n_rt ? &cfg->rt[i] : &cfg->lt[i - cfg->n_rt];
        NEED(!sp->login[0] == !sp->password[0],
             "tunnel login and password must be supplied together (otherwise the listener would be unauthenticated)");
    }
    rc = 0;
out:
#undef VALUE
#undef NEED
    wt_free(pool);
    return rc;
}

void wt_args_usage(char *buf, size_t cap)
{
    size_t n = 0;

    n += wt_snprintf(buf + n, cap - n, "wstunnel BOF v%s: client for erebe/wstunnel over websocket (server v10 and later)\r\n", WT_VERSION);
    n += wt_snprintf(buf + n, cap - n, "usage: wstunnel [wstunnel client] ws[s]://SERVER[:port] {-L | -R} SPEC ... [options]\r\n");
    n += wt_snprintf(buf + n, cap - n, "\r\nreverse tunnels: the listener is on the SERVER, traffic leaves from this host:\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -R socks5://[BIND:]PORT            dynamic SOCKS5 on the server   e.g. -R socks5://0.0.0.0:1080\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -R tcp://[BIND:]PORT:HOST:PORT     static forward                e.g. -R tcp://0.0.0.0:3390:10.0.0.5:3389\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -R udp://[BIND:]PORT:HOST:PORT     UDP forward                   e.g. -R udp://0.0.0.0:5353:10.0.0.8:53\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -R http://[BIND:]PORT              dynamic HTTP proxy on the server\r\n");
    n += wt_snprintf(buf + n, cap - n, "local tunnels: the listener is on THIS host, traffic leaves from the server:\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -L socks5://[BIND:]PORT | -L tcp://[BIND:]PORT:HOST:PORT | -L udp://[BIND:]PORT:HOST:PORT | -L http://[BIND:]PORT\r\n");
    n += wt_snprintf(buf + n, cap - n, "server options:\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -P, --http-upgrade-path-prefix SECRET        default v1\r\n");
    n += wt_snprintf(buf + n, cap - n, "      --http-upgrade-credentials USER[:PASS]   sent as Authorization: Basic\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -H, --http-headers \"Name: value\"             repeatable, Host: is honoured\r\n");
    n += wt_snprintf(buf + n, cap - n, "      --tls-verify-certificate | --tls-sni-override NAME | --websocket-mask-frame\r\n");
    n += wt_snprintf(buf + n, cap - n, "      --websocket-ping-frequency 30s | --reverse-tunnel-connection-retry-max-backoff 1s\r\n");
    n += wt_snprintf(buf + n, cap - n, "  -p, --http-proxy [USER:PASS@]HOST:PORT        upstream proxy, reached with CONNECT\r\n");
    n += wt_snprintf(buf + n, cap - n, "spec options: ?timeout_sec=30 (udp/socks5/http, 0 disables)  ?login=U&password=P  ?proxy_protocol (tcp)\r\n");
    n += wt_snprintf(buf + n, cap - n, "commands: wstunnel-status  wstunnel-stop\r\n");
}

static const char *proto_name(int t)
{
    switch (t) {
    case WT_PROTO_TCP: return "tcp";
    case WT_PROTO_UDP: return "udp";
    case WT_PROTO_SOCKS5: return "socks5";
    default: return "http";
    }
}

size_t wt_spec_text(const wt_spec *s, int reverse, char *buf, size_t cap)
{
    size_t n = wt_snprintf(buf, cap, "%s %s://", reverse ? "-R" : "-L", proto_name(s->type));
    const char *b = s->bind;

    if (wt_strchr(b, ':'))
        n += wt_snprintf(buf + n, cap - n, "[%s]:%d", b, s->bind_port);
    else
        n += wt_snprintf(buf + n, cap - n, "%s:%d", b, s->bind_port);
    if (s->type == WT_PROTO_TCP || s->type == WT_PROTO_UDP)
        n += wt_snprintf(buf + n, cap - n, ":%s:%d", s->dest, s->dest_port);
    return n;
}

void wt_args_summary(const wt_cfg *cfg, char *buf, size_t cap)
{
    size_t n = wt_snprintf(buf, cap, "%s://%s:%d prefix=%s auth=%s verify=%s mask=%s ping=%ds proxy=%s",
                           cfg->tls ? "wss" : "ws", cfg->host, cfg->port,
                           cfg->path_prefix[0] && !wt_streq(cfg->path_prefix, "v1") ? "custom" : "v1",
                           cfg->auth[0] ? "basic" : "none", cfg->verify_cert ? "on" : "off",
                           cfg->mask_frames ? "on" : "off", cfg->ping_sec,
                           cfg->proxy_host[0] ? cfg->proxy_host : "none");
    int i;

    for (i = 0; i < cfg->n_rt && n < cap; i++) {
        char t[400];
        wt_spec_text(&cfg->rt[i], 1, t, sizeof t);
        n += wt_snprintf(buf + n, cap - n, " | %s", t);
    }
    for (i = 0; i < cfg->n_lt && n < cap; i++) {
        char t[400];
        wt_spec_text(&cfg->lt[i], 0, t, sizeof t);
        n += wt_snprintf(buf + n, cap - n, " | %s", t);
    }
}
