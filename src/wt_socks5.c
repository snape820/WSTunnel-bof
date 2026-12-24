/*
 * wt_socks5.c -- server-side SOCKS5, HTTP-proxy and SOCKS5-datagram parsing.
 *
 * For -L socks5:// and -L http:// the BOF is the proxy: it performs the
 * handshake with the local client itself. For the reverse variants the
 * server does the handshake and sends the destination back in a cookie, so
 * only wt_socks_udp_* are needed on that path (UDP ASSOCIATE relays).
 *
 * Replies and error codes follow what upstream does on its own listener:
 * success is reported as 127.0.0.1:0, and a failed tunnel is a general
 * failure (0x01).
 */
#include "wt.h"

static int lower_ascii(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

static int ct_eq(const char *a, size_t la, const char *b)
{
    unsigned char d = 0;
    size_t lb = strlen(b), i;

    for (i = 0; i < la || i < lb; i++)
        d |= (unsigned char)(i < la ? a[i] : 0) ^ (unsigned char)(i < lb ? b[i] : 0);
    return d == 0;
}

static int host_from_atyp(const unsigned char *p, int atyp, char *host, size_t hcap)
{
    SOCKADDR_STORAGE ss;
    size_t i;

    memset(&ss, 0, sizeof ss);
    if (atyp == 1) {
        ss.ss_family = AF_INET;
        memcpy(&((SOCKADDR_IN *)&ss)->sin_addr, p, 4);
        return wt_ip_to_text((SOCKADDR *)&ss, host, hcap);
    }
    if (atyp == 4) {
        ss.ss_family = AF_INET6;
        memcpy(&((SOCKADDR_IN6 *)&ss)->sin6_addr, p, 16);
        return wt_ip_to_text((SOCKADDR *)&ss, host, hcap);
    }
    if (atyp == 3) {
        size_t n = p[0];
        if (n == 0 || n + 1 > hcap)
            return -1;
        for (i = 0; i < n; i++) {
            unsigned char c = p[1 + i];
            if (c <= 0x20 || c >= 0x7f)
                return -1;
            host[i] = (char)lower_ascii(c);
        }
        host[n] = 0;
        return 0;
    }
    return -1;
}

int wt_socks5_parse(const unsigned char *p, size_t n, const char *login, const char *password, wt_socks_req *req)
{
    int have_creds = login && login[0] && password;

    if (req->stage == 2 || req->stage == 3)
        return 1;
    if (req->stage == 5) {
        req->stage = 1;   /* the caller has answered the user/password exchange */
    } else if (req->stage == 4) {
        /* RFC 1929: VER ULEN UNAME PLEN PASSWD */
        size_t ulen, plen;

        if (n < 2)
            return 0;
        if (p[0] != 0x01)
            return -1;
        ulen = p[1];
        if (n < 2 + ulen + 1)
            return 0;
        plen = p[2 + ulen];
        if (n < 3 + ulen + plen)
            return 0;
        req->up_ok = ulen == strlen(login) && plen == strlen(password) &&
                     !memcmp(p + 2, login, ulen) && !memcmp(p + 3 + ulen, password, plen);
        req->consumed = 3 + ulen + plen;
        req->stage = 5;
        return 1;
    } else if (req->stage == 0) {
        unsigned nmethods;
        size_t i;
        int m_none = 0, m_userpass = 0;

        if (n < 2)
            return 0;
        if (p[0] != 0x05)
            return -1;
        nmethods = p[1];
        if (n < 2 + nmethods)
            return 0;
        for (i = 0; i < nmethods; i++) {
            if (p[2 + i] == 0x00) m_none = 1;
            else if (p[2 + i] == 0x02) m_userpass = 1;
        }
        req->consumed = 2 + nmethods;
        if (have_creds ? !m_userpass : !m_none) {
            req->stage = 3;
            return 1;
        }
        req->method = have_creds ? 0x02 : 0x00;
        req->stage = have_creds ? 4 : 1;
        return 0;
    }

    /* request: VER CMD RSV ATYP ADDR PORT */
    if (n < 4)
        return 0;
    if (p[0] != 0x05)
        return -1;
    req->cmd = p[1];
    req->atyp = p[3];
    {
        const unsigned char *a = p + 4;
        size_t alen, port_at;

        if (req->atyp == 1) alen = 4;
        else if (req->atyp == 4) alen = 16;
        else if (req->atyp == 3) {
            if (n < 5)
                return 0;
            alen = 1 + (size_t)p[4];
        } else return -1;
        port_at = 4 + alen;
        if (n < port_at + 2)
            return 0;
        if (req->cmd == 1 || req->cmd == 3) {
            if (host_from_atyp(a, req->atyp, req->host, sizeof req->host) < 0)
                return -1;
            req->port = wt_be16(p + port_at);
        }
        req->consumed = port_at + 2;
    }
    req->stage = 2;
    return 1;
}

void wt_socks_method_reply(unsigned char out[2], int method)
{
    out[0] = 0x05;
    out[1] = (unsigned char)method;
}

void wt_socks_reply(unsigned char *out, size_t *n, int rep, int atyp, const unsigned char *addr, int port)
{
    size_t alen = atyp == 4 ? 16 : 4;

    out[0] = 0x05;
    out[1] = (unsigned char)rep;
    out[2] = 0x00;
    out[3] = (unsigned char)atyp;
    memcpy(out + 4, addr, alen);
    out[4 + alen] = (unsigned char)(port >> 8);
    out[5 + alen] = (unsigned char)port;
    *n = 6 + alen;
}

int wt_httpproxy_parse(const unsigned char *p, size_t n, const char *auth_token, wt_http_req *req)
{
    static const unsigned char term[4] = {'\r', '\n', '\r', '\n'};
    const unsigned char *sp1, *sp2, *end;
    size_t i;

    memset(req, 0, sizeof *req);
    req->auth_ok = 1;
    for (i = 0; i + 4 <= n; i++) {
        if (!memcmp(p + i, term, 4))
            break;
    }
    if (i + 4 > n)
        return n >= WT_HEAD_MAX ? -1 : 0;   /* not a complete head within the limit */
    req->head_len = i + 4;

    end = p + i;
    sp1 = (const unsigned char *)memchr(p, ' ', (size_t)(end - p));
    if (!sp1)
        return -1;
    sp2 = (const unsigned char *)memchr(sp1 + 1, ' ', (size_t)(end - sp1 - 1));
    if (!sp2)
        return -1;
    req->is_connect = (sp1 - p == 7 && !memcmp(p, "CONNECT", 7));

    /* Proxy-Authorization among the headers */
    {
        const unsigned char *val;
        size_t vlen;
        if (ws_find_header(p, req->head_len, "Proxy-Authorization", &val, &vlen)) {
            if (auth_token) {
                const char *want_prefix = "Basic ";
                size_t pl = strlen(want_prefix);
                req->auth_ok = vlen > pl && !memcmp(val, want_prefix, pl) && ct_eq((const char *)val + pl, vlen - pl, auth_token);
            }
        } else {
            req->auth_ok = auth_token == NULL;
        }
    }

    if (req->is_connect) {
        /* CONNECT host:port HTTP/1.x */
        return wt_parse_hostport((const char *)sp1 + 1, (size_t)(sp2 - sp1) - 1, req->host, sizeof req->host, &req->port, 443) < 0 ? -1 : 1;
    }
    /* METHOD http://host[:port]/path HTTP/1.x -- only the absolute form names a destination */
    {
        const char *t = (const char *)sp1 + 1;
        size_t tlen = (size_t)(sp2 - sp1) - 1;
        const char *auth, *slash;
        size_t hn;
        int defport;

        if (tlen > 7 && !memcmp(t, "http://", 7)) {
            auth = t + 7; defport = 80;
        } else if (tlen > 8 && !memcmp(t, "https://", 8)) {
            auth = t + 8; defport = 443;
        } else {
            return -1;
        }
        slash = (const char *)memchr(auth, '/', (size_t)(t + tlen - auth));
        hn = slash ? (size_t)(slash - auth) : (size_t)(t + tlen - auth);
        if (wt_parse_hostport(auth, hn, req->host, sizeof req->host, &req->port, defport) < 0 || !req->host[0])
            return -1;
    }
    return 1;
}

int wt_socks_udp_parse(const unsigned char *p, size_t n, char *host, size_t hcap, int *port, size_t *hdr_len)
{
    size_t alen;
    const unsigned char *a;

    if (n < 4)
        return -1;
    if (p[0] != 0 || p[1] != 0 || p[2] != 0)
        return -2;   /* reserved or fragmented: drop silently */
    if (p[3] == 1) alen = 4;
    else if (p[3] == 4) alen = 16;
    else if (p[3] == 3) {
        if (n < 5)
            return -1;
        alen = 1 + (size_t)p[4];
    } else return -1;
    if (n < 4 + alen + 2)
        return -1;
    a = p + 4;
    if (host_from_atyp(a, p[3], host, hcap) < 0)
        return -1;
    *port = wt_be16(p + 4 + alen);
    *hdr_len = 4 + alen + 2;
    return 0;
}

int wt_socks_udp_build(unsigned char *out, size_t cap, const char *host, int port)
{
    SOCKADDR_STORAGE ss;
    size_t n;

    if (wt_parse_ip(host, strlen(host), &ss) && ss.ss_family == AF_INET) {
        if (cap < 10) return -1;
        out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 1;
        memcpy(out + 4, &((SOCKADDR_IN *)&ss)->sin_addr, 4);
        n = 8;
    } else if (wt_parse_ip(host, strlen(host), &ss) && ss.ss_family == AF_INET6) {
        if (cap < 22) return -1;
        out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 4;
        memcpy(out + 4, &((SOCKADDR_IN6 *)&ss)->sin6_addr, 16);
        n = 20;
    } else {
        n = strlen(host);
        if (n == 0 || n > 255 || cap < 6 + n) return -1;
        out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 3;
        out[4] = (unsigned char)n;
        memcpy(out + 5, host, n);
        n = 5 + n;
    }
    out[n] = (unsigned char)(port >> 8);
    out[n + 1] = (unsigned char)port;
    return (int)(n + 2);
}
