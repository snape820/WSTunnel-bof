/*
 * wt_ws.c -- RFC 6455 framing and the HTTP upgrade exchange.
 *
 * One wstunnel tunnel is one WebSocket. Upstream's server (fastwebsockets)
 * only unmasks client frames when it is started with --websocket-mask-frame,
 * so this BOF sends unmasked frames unless told otherwise, exactly like the
 * upstream client. The header names and their order reproduce what hyper
 * writes on the wire for the upstream client.
 */
#include "wt.h"

void ws_put_frame(wt_buf *out, int opcode, const void *payload, size_t len, int masked)
{
    unsigned char hdr[14];
    unsigned char mask[4];
    size_t hl = 2, i;
    const unsigned char *p = (const unsigned char *)payload;
    unsigned char *d;

    hdr[0] = (unsigned char)(0x80 | (opcode & 0x0f));
    if (len < 126) {
        hdr[1] = (unsigned char)len;
    } else if (len < 65536) {
        hdr[1] = 126;
        hdr[2] = (unsigned char)(len >> 8);
        hdr[3] = (unsigned char)len;
        hl = 4;
    } else {
        hdr[1] = 127;
        for (i = 0; i < 8; i++)
            hdr[2 + i] = (unsigned char)((unsigned long long)len >> ((7 - i) * 8));
        hl = 10;
    }
    if (masked) {
        unsigned int m = (unsigned int)wt_rand_u32();
        mask[0] = (unsigned char)m; mask[1] = (unsigned char)(m >> 8);
        mask[2] = (unsigned char)(m >> 16); mask[3] = (unsigned char)(m >> 24);
        hdr[1] |= 0x80;
        memcpy(hdr + hl, mask, 4);
        hl += 4;
    }
    if (wb_put(out, hdr, hl) < 0)
        return;
    if (!len)
        return;
    if (!masked) {
        wb_put(out, payload, len);
        return;
    }
    if (wb_reserve(out, len) < 0)
        return;
    d = out->p + out->off + out->len;
    for (i = 0; i < len; i++)
        d[i] = (unsigned char)(p[i] ^ mask[i & 3]);
    out->len += len;
}

void ws_put_close(wt_buf *out, int code, int masked)
{
    unsigned char p[2];

    p[0] = (unsigned char)(code >> 8);
    p[1] = (unsigned char)code;
    ws_put_frame(out, WS_CLOSE, p, 2, masked);
}

int ws_check_accept(const char *key, const unsigned char *accept, size_t accept_len)
{
    char want[29];

    if (!key || wt_ws_accept(key, want) < 0)
        return 0;
    return accept_len == 28 && memcmp(want, accept, 28) == 0;
}

static int ws_lower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

/* Case-insensitive name match over exactly nl bytes. */
static int name_eq(const unsigned char *p, const char *name, size_t nl)
{
    size_t i;

    for (i = 0; i < nl; i++)
        if (ws_lower(p[i]) != ws_lower(name[i]))
            return 0;
    return 1;
}

int ws_find_header(const unsigned char *head, size_t n, const char *name, const unsigned char **val, size_t *vlen)
{
    const unsigned char *p = head, *end = head + n;
    size_t nl = strlen(name);
    int first = 1;

    while (p < end) {
        const unsigned char *eol = (const unsigned char *)memchr(p, '\n', (size_t)(end - p));
        const unsigned char *line_end, *colon;
        size_t ll;

        if (!eol)
            break;
        line_end = eol;
        if (line_end > p && line_end[-1] == '\r')
            line_end--;
        ll = (size_t)(line_end - p);
        if (!first && ll == 0)
            break;   /* end of headers */
        colon = (const unsigned char *)memchr(p, ':', ll);
        if (!first && colon && (size_t)(colon - p) == nl && name_eq(p, name, nl)) {
            const unsigned char *v = colon + 1, *ve = line_end;
            while (v < ve && (*v == ' ' || *v == '\t'))
                v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
                ve--;
            *val = v;
            *vlen = (size_t)(ve - v);
            return 1;
        }
        first = 0;
        p = eol + 1;
    }
    return 0;
}

int ws_status_code(const unsigned char *head, size_t n)
{
    size_t i = 0;
    unsigned long long code;

    while (i < n && head[i] != ' ')
        i++;
    while (i < n && head[i] == ' ')
        i++;
    if (n - i < 3 || wt_parse_u((const char *)head + i, 3, &code) < 0)
        return -1;
    return (int)code;
}
