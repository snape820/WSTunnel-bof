/*
 * wt_crypto.c -- the primitives the wstunnel handshake needs, and nothing more.
 *
 * SHA-1 verifies the server's Sec-WebSocket-Accept. HMAC-SHA256 signs the
 * tunnel JWT: the server decodes that token without checking the signature
 * (jsonwebtoken::dangerous::insecure_decode), but upstream signs it properly
 * and so do we, so the BOF stays correct against a server that starts
 * verifying.
 */
#include "wt.h"


typedef unsigned int wt_u32;
typedef unsigned long long wt_u64;

/* -------------------------------------------------------------- SHA-256 */

typedef struct {
    wt_u32 h[8];
    wt_u64 bytes;
    unsigned char buf[64];
    size_t fill;
} wt_sha256_ctx;

static const wt_u32 k256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static wt_u32 ror32(wt_u32 x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(wt_sha256_ctx *c, const unsigned char *p)
{
    wt_u32 w[64], a, b, cc, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++, p += 4)
        w[i] = ((wt_u32)p[0] << 24) | ((wt_u32)p[1] << 16) | ((wt_u32)p[2] << 8) | p[3];
    for (i = 16; i < 64; i++) {
        wt_u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        wt_u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        wt_u32 S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        wt_u32 ch = (e & f) ^ (~e & g);
        wt_u32 t1 = h + S1 + ch + k256[i] + w[i];
        wt_u32 S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        wt_u32 maj = (a & b) ^ (a & cc) ^ (b & cc);
        wt_u32 t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(wt_sha256_ctx *c)
{
    static const wt_u32 iv[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    memcpy(c->h, iv, sizeof iv);
    c->bytes = 0;
    c->fill = 0;
}

static void sha256_update(wt_sha256_ctx *c, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;

    c->bytes += len;
    while (len) {
        if (c->fill == 0 && len >= 64) {
            sha256_block(c, p);
            p += 64; len -= 64;
            continue;
        }
        {
            size_t n = 64 - c->fill;
            if (n > len) n = len;
            memcpy(c->buf + c->fill, p, n);
            c->fill += n; p += n; len -= n;
            if (c->fill == 64) {
                sha256_block(c, c->buf);
                c->fill = 0;
            }
        }
    }
}

static void sha256_final(wt_sha256_ctx *c, unsigned char out[32])
{
    wt_u64 bits = c->bytes * 8;
    unsigned char pad = 0x80;
    unsigned char z = 0;
    int i;

    sha256_update(c, &pad, 1);
    while (c->fill != 56)
        sha256_update(c, &z, 1);
    for (i = 7; i >= 0; i--) {
        unsigned char b = (unsigned char)(bits >> (i * 8));
        sha256_update(c, &b, 1);
    }
    for (i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(c->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(c->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(c->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)c->h[i];
    }
}

void wt_sha256(const void *msg, size_t len, unsigned char out[32])
{
    wt_sha256_ctx c;

    sha256_init(&c);
    sha256_update(&c, msg, len);
    sha256_final(&c, out);
}

void wt_hmac_sha256(const void *key, size_t key_len, const void *msg, size_t msg_len, unsigned char out[32])
{
    unsigned char k[64], ipad[64], opad[64], inner[32];
    wt_sha256_ctx c;
    size_t i;

    memset(k, 0, sizeof k);
    if (key_len > 64)
        wt_sha256(key, key_len, k);
    else
        memcpy(k, key, key_len);
    for (i = 0; i < 64; i++) {
        ipad[i] = (unsigned char)(k[i] ^ 0x36);
        opad[i] = (unsigned char)(k[i] ^ 0x5c);
    }
    sha256_init(&c);
    sha256_update(&c, ipad, 64);
    sha256_update(&c, msg, msg_len);
    sha256_final(&c, inner);
    sha256_init(&c);
    sha256_update(&c, opad, 64);
    sha256_update(&c, inner, 32);
    sha256_final(&c, out);
}

/* ---------------------------------------------------------------- SHA-1 */

typedef struct {
    wt_u32 h[5];
    unsigned char buf[64];
    size_t fill;
    wt_u64 bytes;
} wt_sha1_ctx;

/* SHA-1 rotates the other way round from SHA-256. */
static wt_u32 rol32(wt_u32 x, int n) { return (x << n) | (x >> (32 - n)); }

static void sha1_block(wt_sha1_ctx *c, const unsigned char *p)
{
    wt_u32 w[80], a, b, cc, d, e;
    int i;

    for (i = 0; i < 16; i++, p += 4)
        w[i] = ((wt_u32)p[0] << 24) | ((wt_u32)p[1] << 16) | ((wt_u32)p[2] << 8) | p[3];
    for (i = 16; i < 80; i++)
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
    for (i = 0; i < 80; i++) {
        wt_u32 f, k;
        if (i < 20) { f = (b & cc) | (~b & d); k = 0x5a827999; }
        else if (i < 40) { f = b ^ cc ^ d; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdc; }
        else { f = b ^ cc ^ d; k = 0xca62c1d6; }
        {
            wt_u32 t = rol32(a, 5) + f + e + k + w[i];
            e = d; d = cc; cc = rol32(b, 30); b = a; a = t;
        }
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

static void sha1_update(wt_sha1_ctx *c, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;

    c->bytes += len;
    while (len) {
        size_t n = 64 - c->fill;
        if (n > len) n = len;
        memcpy(c->buf + c->fill, p, n);
        c->fill += n; p += n; len -= n;
        if (c->fill == 64) {
            sha1_block(c, c->buf);
            c->fill = 0;
        }
    }
}

static void sha1_start(wt_sha1_ctx *c)
{
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0;
    c->fill = 0; c->bytes = 0;
}

static void sha1_final(wt_sha1_ctx *c, unsigned char out[20])
{
    wt_u64 bits = c->bytes * 8;
    unsigned char tail[8], pad = 0x80, z = 0;
    int i;

    sha1_update(c, &pad, 1);
    while (c->fill != 56)
        sha1_update(c, &z, 1);
    for (i = 0; i < 8; i++)
        tail[i] = (unsigned char)(bits >> ((7 - i) * 8));
    sha1_update(c, tail, 8);
    for (i = 0; i < 5; i++) {
        out[i * 4] = (unsigned char)(c->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(c->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(c->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)c->h[i];
    }
}

void wt_sha1(const void *msg, size_t len, unsigned char out[20])
{
    wt_sha1_ctx c;

    sha1_start(&c);
    sha1_update(&c, msg, len);
    sha1_final(&c, out);
}

int wt_ws_accept(const char *key, char out[29])
{
    static const char magic[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    wt_sha1_ctx c;
    unsigned char digest[20];

    sha1_start(&c);
    sha1_update(&c, key, strlen(key));
    sha1_update(&c, magic, sizeof magic - 1);
    sha1_final(&c, digest);
    return wt_b64_encode(digest, 20, out, 0) == 28 ? 0 : -1;
}

/* -------------------------------------------------------------- base64 */

static const char b64_std[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char b64_url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t wt_b64_encode(const unsigned char *in, size_t n, char *out, int url)
{
    const char *alpha = url ? b64_url : b64_std;
    size_t i, o = 0;

    for (i = 0; i + 2 < n; i += 3) {
        wt_u32 v = ((wt_u32)in[i] << 16) | ((wt_u32)in[i + 1] << 8) | in[i + 2];
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        out[o++] = alpha[(v >> 6) & 63];
        out[o++] = alpha[v & 63];
    }
    if (i < n) {
        wt_u32 v = (wt_u32)in[i] << 16;
        if (i + 1 < n) v |= (wt_u32)in[i + 1] << 8;
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        if (i + 1 < n) {
            out[o++] = alpha[(v >> 6) & 63];
            if (!url) out[o++] = '=';
        } else if (!url) {
            out[o++] = '=';
            out[o++] = '=';
        }
    }
    out[o] = 0;
    return o;
}

static int b64_val(char c, int url)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == (url ? '-' : '+')) return 62;
    if (c == (url ? '_' : '/')) return 63;
    return -1;
}

int wt_b64_decode(const char *in, size_t n, unsigned char *out, size_t cap)
{
    int url = 0, quad[4], qn = 0, v;
    size_t i, o = 0;

    for (i = 0; i < n; i++) {
        if (in[i] == '=')
            break;
        if (in[i] == '-' || in[i] == '_') url = 1;
    }
    for (i = 0; i < n; i++) {
        char c = in[i];
        if (c == '=')
            break;
        v = b64_val(c, url);
        if (v < 0)
            return -1;
        quad[qn++] = v;
        if (qn == 4) {
            if (o + 3 > cap) return -1;
            out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
            out[o++] = (unsigned char)((quad[1] << 4) | (quad[2] >> 2));
            out[o++] = (unsigned char)((quad[2] << 6) | quad[3]);
            qn = 0;
        }
    }
    if (qn == 2) {
        if (o + 1 > cap) return -1;
        out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
    } else if (qn == 3) {
        if (o + 2 > cap) return -1;
        out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
        out[o++] = (unsigned char)((quad[1] << 4) | (quad[2] >> 2));
    } else if (qn == 1) {
        return -1;
    }
    return (int)o;
}

/* ------------------------------------------------------------- UUID v7 */

void wt_uuid_v7(char out[37])
{
    unsigned char b[16];
    wt_u64 ms = wt_epoch_ms();
    int i;

    if (wt_rand_bytes(b, sizeof b) < 0) {
        for (i = 0; i < 16; i++)
            b[i] = (unsigned char)((ms >> ((i & 7) * 8)) ^ (unsigned char)(wt_now_ms() >> (i & 31)) ^ (unsigned char)(i * 0x9d));
    }
    for (i = 5; i >= 0; i--)
        b[i] = (unsigned char)(ms & 0xff), ms >>= 8;
    b[6] = (unsigned char)((b[6] & 0x0f) | 0x70);
    b[8] = (unsigned char)((b[8] & 0x3f) | 0x80);
    wt_snprintf(out, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}
