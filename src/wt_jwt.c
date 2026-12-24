/*
 * wt_jwt.c -- the tunnel token.
 *
 * Upstream puts its request in the Sec-WebSocket-Protocol header as
 *   "v1, authorization.bearer.<jwt>"
 * with an HS256 token whose claims are {id, p, r, rp}: a UUID, the serde
 * encoding of LocalProtocol, and the destination host and port. For reverse
 * SOCKS5 / HTTP-proxy tunnels the server answers with the visitor's real
 * destination in a Cookie header holding the same kind of token.
 */
#include "wt.h"

static size_t json_escape(char *out, size_t cap, const char *s)
{
    size_t o = 0;

    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;

        if (o + 7 >= cap)
            break;
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            o += wt_snprintf(out + o, cap - o, "\\u%04x", (unsigned int)c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
    return o;
}

/* serde's JSON for the LocalProtocol variants the WebSocket client can request. */
size_t wt_p_json(char *out, size_t cap, int ptype, int timeout_sec, int proxy_protocol, const char *login, const char *password)
{
    char to[48] = "null";
    char cred[384] = "null";

    if (timeout_sec > 0)
        wt_snprintf(to, sizeof to, "{\"secs\":%d,\"nanos\":0}", timeout_sec);
    if (login && login[0] && password) {
        char lu[192], pu[192];
        json_escape(lu, sizeof lu, login);
        json_escape(pu, sizeof pu, password);
        wt_snprintf(cred, sizeof cred, "[\"%s\",\"%s\"]", lu, pu);
    }
    switch (ptype) {
    case WT_P_TCP:
        return wt_snprintf(out, cap, "{\"Tcp\":{\"proxy_protocol\":%s}}", proxy_protocol ? "true" : "false");
    case WT_P_UDP:
        return wt_snprintf(out, cap, "{\"Udp\":{\"timeout\":%s}}", to);
    case WT_P_REVERSE_TCP:
        return wt_snprintf(out, cap, "\"ReverseTcp\"");
    case WT_P_REVERSE_UDP:
        return wt_snprintf(out, cap, "{\"ReverseUdp\":{\"timeout\":%s}}", to);
    case WT_P_REVERSE_SOCKS5:
        return wt_snprintf(out, cap, "{\"ReverseSocks5\":{\"timeout\":%s,\"credentials\":%s}}", to, cred);
    case WT_P_REVERSE_HTTP:
        return wt_snprintf(out, cap, "{\"ReverseHttpProxy\":{\"timeout\":%s,\"credentials\":%s}}", to, cred);
    default:
        return 0;
    }
}

/*
 * Scratch for building and reading tokens. Large buffers stay out of stack
 * frames: a frame over one page makes gcc emit a call to __chkstk_ms, which
 * nothing resolves inside beacon. Single-threaded and never re-entered.
 */
static struct {
    char uid[37], pj[768], hj[300], name[64], payload[2048], b64h[128], b64p[2048], b64s[64];
    unsigned char sig[32], rbuf[4096];
} g_jwt;

size_t wt_jwt_build(char *out, size_t cap, const char *id, int ptype, int timeout_sec, int proxy_protocol,
                    const char *login, const char *password, const char *host, int port, const unsigned char key[16])
{
    static const char header[] = "{\"typ\":\"JWT\",\"alg\":\"HS256\"}";
    size_t nh, np, ns, total, nt;

    if (!id) {
        wt_uuid_v7(g_jwt.uid);
        id = g_jwt.uid;
    }
    nt = wt_p_json(g_jwt.pj, sizeof g_jwt.pj, ptype, timeout_sec, proxy_protocol, login, password);
    if (nt + 1 >= sizeof g_jwt.pj)
        return 0;
    if (wt_host_for_jwt(host, g_jwt.hj, sizeof g_jwt.hj) < 0)
        return 0;
    nt = wt_snprintf(g_jwt.payload, sizeof g_jwt.payload, "{\"id\":\"%s\",\"p\":%s,\"r\":\"%s\",\"rp\":%d}", id, g_jwt.pj, g_jwt.hj, port);
    if (nt + 1 >= sizeof g_jwt.payload)
        return 0;
    nh = wt_b64_encode((const unsigned char *)header, sizeof header - 1, g_jwt.b64h, 1);
    np = wt_b64_encode((const unsigned char *)g_jwt.payload, nt, g_jwt.b64p, 1);
    total = nh + 1 + np;
    if (total + 1 + 44 + 1 > cap)
        return 0;
    memcpy(out, g_jwt.b64h, nh);
    out[nh] = '.';
    memcpy(out + nh + 1, g_jwt.b64p, np);
    wt_hmac_sha256(key, 16, out, total, g_jwt.sig);
    ns = wt_b64_encode(g_jwt.sig, 32, g_jwt.b64s, 1);
    out[total] = '.';
    memcpy(out + total + 1, g_jwt.b64s, ns + 1);
    return total + 1 + ns;
}

/* Name of the serde variant inside "p": either a bare string or the single key of an object. */
static int variant_name(const char *b, size_t n, const wt_jval *pv, char *name, size_t cap)
{
    size_t pos;
    wt_jval k;

    if (pv->type == 's')
        return wt_json_string(b, pv, name, cap);
    if (pv->type != 'o')
        return -1;
    pos = (size_t)(pv->s - b) + 1;
    while (pos < n && (b[pos] == ' ' || b[pos] == '\t' || b[pos] == '\r' || b[pos] == '\n'))
        pos++;
    if (wt_json_value(b, n, &pos, &k) < 0 || k.type != 's')
        return -1;
    return wt_json_string(b, &k, name, cap);
}

int wt_jwt_read_dest(const char *jwt, size_t n, wt_jwt_dest *out)
{
    const char *dot1 = memchr(jwt, '.', n), *dot2;
    const char *payload = (const char *)g_jwt.rbuf;
    char *name = g_jwt.name;
    int plen;
    size_t pos = 0, hl;
    wt_jval root, pv, rv, rpv, inner, tv;
    long long port;

    memset(out, 0, sizeof *out);
    out->timeout_sec = 30;
    if (!dot1)
        return -1;
    dot2 = memchr(dot1 + 1, '.', n - (size_t)(dot1 - jwt) - 1);
    if (!dot2)
        return -1;
    plen = wt_b64_decode(dot1 + 1, (size_t)(dot2 - dot1) - 1, g_jwt.rbuf, sizeof g_jwt.rbuf);
    if (plen <= 0)
        return -1;
    if (wt_json_value(payload, (size_t)plen, &pos, &root) < 0 || root.type != 'o')
        return -1;
    if (wt_json_get(payload, (size_t)plen, &root, "p", &pv) < 0)
        return -1;
    if (variant_name(payload, (size_t)plen, &pv, name, 64) < 0)
        return -1;
    out->is_udp = wt_streq(name, "Udp");
    if (out->is_udp && pv.type == 'o' &&
        wt_json_get(payload, (size_t)plen, &pv, "Udp", &inner) == 0 &&
        wt_json_get(payload, (size_t)plen, &inner, "timeout", &tv) == 0) {
        wt_jval secs;
        long long s;
        if (tv.type == 'z') {
            out->timeout_sec = 0;
        } else if (tv.type == 'o' && wt_json_get(payload, (size_t)plen, &tv, "secs", &secs) == 0 &&
                   wt_json_int(payload, &secs, &s) == 0) {
            out->timeout_sec = (int)s;
        }
    }
    if (wt_json_get(payload, (size_t)plen, &root, "r", &rv) < 0 || rv.type != 's')
        return -1;
    if (wt_json_string(payload, &rv, out->host, sizeof out->host) < 0 || !out->host[0])
        return -1;
    /* The server writes an IPv6 destination the way url::Host prints it: in brackets. */
    hl = strlen(out->host);
    if (hl > 2 && out->host[0] == '[' && out->host[hl - 1] == ']') {
        memmove(out->host, out->host + 1, hl - 2);
        out->host[hl - 2] = 0;
    }
    if (wt_json_get(payload, (size_t)plen, &root, "rp", &rpv) < 0 || wt_json_int(payload, &rpv, &port) < 0)
        return -1;
    if (port < 0 || port > 65535)
        return -1;
    out->port = (int)port;
    out->has_dest = 1;
    return 0;
}
