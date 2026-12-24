/*
 * wt_libc.c -- the little libc a BOF needs.
 *
 * memcpy/memmove/memset/memcmp/strlen keep their standard names because gcc
 * calls them on its own for struct copies and recognised loops. An undefined
 * reference to any of them would make beacon refuse the object file.
 */
#include "wt.h"

typedef unsigned long long wt_u64;
typedef unsigned int wt_u32;

/* ------------------------------------------------------ implicit libc */

void *memcpy(void *d, const void *s, size_t n)
{
    unsigned char *dp = (unsigned char *)d;
    const unsigned char *sp = (const unsigned char *)s;

    while (n >= 8) {
        *(wt_u64 *)dp = *(const wt_u64 *)sp;
        dp += 8; sp += 8; n -= 8;
    }
    while (n--)
        *dp++ = *sp++;
    return d;
}

void *memmove(void *d, const void *s, size_t n)
{
    unsigned char *dp = (unsigned char *)d;
    const unsigned char *sp = (const unsigned char *)s;

    if (dp < sp || dp >= sp + n)
        return memcpy(d, s, n);
    dp += n; sp += n;
    while (n >= 8) {
        dp -= 8; sp -= 8; n -= 8;
        *(wt_u64 *)dp = *(const wt_u64 *)sp;
    }
    while (n--)
        *--dp = *--sp;
    return d;
}

void *memset(void *d, int c, size_t n)
{
    unsigned char *dp = (unsigned char *)d;
    wt_u64 w = (unsigned char)c;

    w |= w << 8; w |= w << 16; w |= w << 32;
    while (n >= 8) {
        *(wt_u64 *)dp = w;
        dp += 8; n -= 8;
    }
    while (n--)
        *dp++ = (unsigned char)c;
    return d;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;

    for (; n; n--, x++, y++)
        if (*x != *y)
            return (int)*x - (int)*y;
    return 0;
}

void *memchr(const void *s, int c, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;

    for (; n; n--, p++)
        if (*p == (unsigned char)c)
            return (void *)p;
    return NULL;
}

size_t strlen(const char *s)
{
    const char *p = s;

    while (*p)
        p++;
    return (size_t)(p - s);
}

/* ----------------------------------------------------------- strings */

int wt_streq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static char wt_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

int wt_streqi(const char *a, const char *b)
{
    while (*a && wt_lower(*a) == wt_lower(*b)) { a++; b++; }
    return *a == *b;
}

int wt_starts(const char *s, const char *prefix)
{
    while (*prefix) {
        if (*s++ != *prefix++)
            return 0;
    }
    return 1;
}

const char *wt_strchr(const char *s, int c)
{
    for (; *s; s++)
        if (*s == (char)c)
            return s;
    return c == 0 ? s : NULL;
}

void wt_to_lower(char *s)
{
    for (; *s; s++)
        *s = wt_lower(*s);
}

/* --------------------------------------------------------- formatting */

typedef struct {
    char *p;
    size_t cap, n;
} sink;

static void sk_c(sink *k, char c)
{
    if (k->n + 1 < k->cap)
        k->p[k->n] = c;
    k->n++;
}

static void sk_s(sink *k, const char *s, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        sk_c(k, s[i]);
}

static void sk_pad(sink *k, int n, char c)
{
    while (n-- > 0)
        sk_c(k, c);
}

static void sk_num(sink *k, wt_u64 v, int negative, int base, int upper, int width, int prec, int left, int zero)
{
    const char *lo = "0123456789abcdef", *up = "0123456789ABCDEF";
    const char *dig = upper ? up : lo;
    char tmp[72];
    int nd = 0, len, i;

    if (!(v == 0 && prec == 0)) {
        do {
            tmp[nd++] = dig[v % (wt_u64)base];
            v /= (wt_u64)base;
        } while (v);
    }
    len = nd;
    if (len < prec)
        len = prec;
    if (negative)
        len++;
    if (!left && !zero)
        sk_pad(k, width - len, ' ');
    if (negative)
        sk_c(k, '-');
    if (!left && zero)
        sk_pad(k, width - len, '0');
    sk_pad(k, prec - nd, '0');
    for (i = nd - 1; i >= 0; i--)
        sk_c(k, tmp[i]);
    if (left)
        sk_pad(k, width - len, ' ');
}

static void sk_wide(sink *k, const wchar_t *ws)
{
    unsigned int u;

    for (; *ws; ws++) {
        u = (unsigned int)*ws;
        if (u >= 0xd800 && u < 0xdc00 && ws[1] >= 0xdc00 && ws[1] < 0xe000) {
            u = 0x10000 + ((u - 0xd800) << 10) + ((unsigned int)ws[1] - 0xdc00);
            ws++;
        }
        if (u < 0x80) {
            sk_c(k, (char)u);
        } else if (u < 0x800) {
            sk_c(k, (char)(0xc0 | (u >> 6)));
            sk_c(k, (char)(0x80 | (u & 0x3f)));
        } else if (u < 0x10000) {
            sk_c(k, (char)(0xe0 | (u >> 12)));
            sk_c(k, (char)(0x80 | ((u >> 6) & 0x3f)));
            sk_c(k, (char)(0x80 | (u & 0x3f)));
        } else {
            sk_c(k, (char)(0xf0 | (u >> 18)));
            sk_c(k, (char)(0x80 | ((u >> 12) & 0x3f)));
            sk_c(k, (char)(0x80 | ((u >> 6) & 0x3f)));
            sk_c(k, (char)(0x80 | (u & 0x3f)));
        }
    }
}

size_t wt_vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap)
{
    sink k;

    k.p = buf; k.cap = cap; k.n = 0;
    for (; *fmt; fmt++) {
        int left = 0, zero = 0, width = 0, prec = -1, big = 0, wide = 0;

        if (*fmt != '%') {
            sk_c(&k, *fmt);
            continue;
        }
        fmt++;
        if (*fmt == '%') {
            sk_c(&k, '%');
            continue;
        }
        for (;;) {
            if (*fmt == '-') left = 1;
            else if (*fmt == '0') zero = 1;
            else if (*fmt == '+' || *fmt == ' ') ;
            else break;
            fmt++;
        }
        if (*fmt == '*') {
            width = va_arg(ap, int);
            if (width < 0) { left = 1; width = -width; }
            fmt++;
        } else {
            while (*fmt >= '0' && *fmt <= '9')
                width = width * 10 + (*fmt++ - '0');
        }
        if (*fmt == '.') {
            fmt++;
            prec = 0;
            if (*fmt == '*') {
                prec = va_arg(ap, int);
                fmt++;
            } else {
                while (*fmt >= '0' && *fmt <= '9')
                    prec = prec * 10 + (*fmt++ - '0');
            }
        }
        for (;;) {
            if (fmt[0] == 'l' && fmt[1] == 'l') { big = 1; fmt += 2; }
            else if (fmt[0] == 'I' && fmt[1] == '6' && fmt[2] == '4') { big = 1; fmt += 3; }
            else if (*fmt == 'z' || *fmt == 'j' || *fmt == 't') { big = 1; fmt++; }
            else if (*fmt == 'l') { wide = 1; fmt++; }
            else if (*fmt == 'h' || *fmt == 'w') fmt++;
            else break;
        }
        switch (*fmt) {
        case 'd': case 'i': {
            long long v = big ? va_arg(ap, long long) : (long long)va_arg(ap, int);
            sk_num(&k, v < 0 ? (wt_u64)(-v) : (wt_u64)v, v < 0, 10, 0, width, prec, left, zero);
            break;
        }
        case 'u': {
            wt_u64 v = big ? va_arg(ap, wt_u64) : (wt_u64)va_arg(ap, unsigned int);
            sk_num(&k, v, 0, 10, 0, width, prec, left, zero);
            break;
        }
        case 'x': case 'X': {
            wt_u64 v = big ? va_arg(ap, wt_u64) : (wt_u64)va_arg(ap, unsigned int);
            sk_num(&k, v, 0, 16, *fmt == 'X', width, prec, left, zero);
            break;
        }
        case 'o': {
            wt_u64 v = big ? va_arg(ap, wt_u64) : (wt_u64)va_arg(ap, unsigned int);
            sk_num(&k, v, 0, 8, 0, width, prec, left, zero);
            break;
        }
        case 'c': {
            char c = (char)va_arg(ap, int);
            if (!left) sk_pad(&k, width - 1, ' ');
            sk_c(&k, c);
            if (left) sk_pad(&k, width - 1, ' ');
            break;
        }
        case 's': {
            size_t n;
            if (wide) {
                const wchar_t *ws = va_arg(ap, const wchar_t *);
                char tmp[512];
                sink t = { tmp, sizeof tmp, 0 };
                if (!ws) ws = L"";
                sk_wide(&t, ws);
                n = t.n < sizeof tmp ? t.n : sizeof tmp - 1;
                if (prec >= 0 && (size_t)prec < n) n = (size_t)prec;
                if (!left) sk_pad(&k, width - (int)n, ' ');
                sk_s(&k, tmp, n);
            } else {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                n = strlen(s);
                if (prec >= 0 && (size_t)prec < n) n = (size_t)prec;
                if (!left) sk_pad(&k, width - (int)n, ' ');
                sk_s(&k, s, n);
            }
            if (left) sk_pad(&k, width - (int)n, ' ');
            break;
        }
        case 'p': {
            void *p = va_arg(ap, void *);
            sk_s(&k, "0x", 2);
            sk_num(&k, (wt_u64)(uintptr_t)p, 0, 16, 0, 0, -1, 0, 0);
            break;
        }
        case 0:
            fmt--;
            break;
        default:
            sk_c(&k, '%');
            sk_c(&k, *fmt);
            break;
        }
    }
    if (cap)
        k.p[k.n < cap ? k.n : cap - 1] = 0;
    /* Returns what was written, never the ideal length, so that
       n += wt_snprintf(buf + n, cap - n, ...) cannot walk past the buffer. */
    if (!cap)
        return 0;
    return k.n < cap ? k.n : cap - 1;
}

size_t wt_snprintf(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap;
    size_t n;

    va_start(ap, fmt);
    n = wt_vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

/* ---------------------------------------------------------- parsing */

int wt_parse_u(const char *s, size_t n, unsigned long long *out)
{
    unsigned long long v = 0;
    size_t i;

    if (n == 0 || n > 19)
        return -1;
    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9')
            return -1;
        v = v * 10 + (unsigned long long)(s[i] - '0');
    }
    *out = v;
    return 0;
}

int wt_parse_duration(const char *s, int *seconds)
{
    unsigned long long v;
    int mult = 1;
    size_t n = strlen(s);

    if (n && (s[n - 1] == 's' || s[n - 1] == 'm' || s[n - 1] == 'h')) {
        mult = s[n - 1] == 'h' ? 3600 : s[n - 1] == 'm' ? 60 : 1;
        n--;
    }
    if (wt_parse_u(s, n, &v) < 0 || v > 100000ULL)
        return -1;
    *seconds = (int)(v * (unsigned long long)mult);
    return 0;
}

int wt_parse_ip(const char *s, size_t n, SOCKADDR_STORAGE *out)
{
    char tmp[80];
    int rc;

    if (n == 0 || n >= sizeof tmp)
        return 0;
    memcpy(tmp, s, n);
    tmp[n] = 0;
    if (wt_strchr(tmp, '[') || wt_strchr(tmp, ']'))
        return 0;
    memset(out, 0, sizeof *out);
    rc = WI(inet_pton)(AF_INET, tmp, &((SOCKADDR_IN *)out)->sin_addr);
    if (rc == 1) {
        out->ss_family = AF_INET;
        return 1;
    }
    memset(out, 0, sizeof *out);
    rc = WI(inet_pton)(AF_INET6, tmp, &((SOCKADDR_IN6 *)out)->sin6_addr);
    if (rc == 1) {
        out->ss_family = AF_INET6;
        return 1;
    }
    return 0;
}

int wt_parse_hostport(const char *s, size_t n, char *host, size_t hcap, int *port, int default_port)
{
    const char *hostp = s, *colon = NULL, *close;
    size_t hostn = n, portn = 0;
    unsigned long long v;
    int colons = 0;
    size_t i;
    SOCKADDR_STORAGE ss;

    if (n == 0 || n > 300)
        return -1;
    if (s[0] == '[') {
        close = memchr(s, ']', n);
        if (!close)
            return -1;
        hostp = s + 1;
        hostn = (size_t)(close - s) - 1;
        if (!wt_parse_ip(hostp, hostn, &ss) || ss.ss_family != AF_INET6)
            return -1;
        if ((size_t)(close - s) + 1 < n) {
            if (close[1] != ':')
                return -1;
            portn = n - (size_t)(close - s) - 2;
        }
    } else {
        for (i = 0; i < n; i++)
            if (s[i] == ':') { colons++; colon = s + i; }
        if (colons == 1) {
            hostn = (size_t)(colon - s);
            portn = n - hostn - 1;
        } else if (colons > 1 && !wt_parse_ip(s, n, &ss)) {
            return -1;   /* several colons but not an IPv6 literal */
        }
    }
    if (hostn == 0 || hostn + 1 > hcap)
        return -1;
    if (portn) {
        if (wt_parse_u(s + n - portn, portn, &v) < 0 || v > 65535)
            return -1;
        *port = (int)v;
    } else {
        if (default_port < 0)
            return -1;
        *port = default_port;
    }
    memcpy(host, hostp, hostn);
    host[hostn] = 0;
    wt_to_lower(host);
    return 0;
}

int wt_ip_to_text(const SOCKADDR *sa, char *out, size_t cap)
{
    const void *addr;

    if (sa->sa_family == AF_INET) {
        addr = &((const SOCKADDR_IN *)sa)->sin_addr;
    } else if (sa->sa_family == AF_INET6) {
        addr = &((const SOCKADDR_IN6 *)sa)->sin6_addr;
    } else {
        return -1;
    }
    if (!WI(inet_ntop)(sa->sa_family, addr, out, cap))
        return -1;
    return 0;
}

int wt_host_for_jwt(const char *host, char *out, size_t cap)
{
    if (wt_strchr(host, ':'))
        return (int)wt_snprintf(out, cap, "[%s]", host) < (int)cap ? 0 : -1;
    if (strlen(host) + 1 > cap)
        return -1;
    memcpy(out, host, strlen(host) + 1);
    return 0;
}

int wt_utf8_to_wide(const char *s, wchar_t *out, size_t cap)
{
    int n;

    if (!s || !*s) {
        if (cap < 1)
            return -1;
        out[0] = 0;
        return 0;
    }
    n = WI(MultiByteToWideChar)(CP_UTF8, 0, s, -1, out, (int)cap);
    return n > 0 ? n - 1 : -1;
}

/* ------------------------------------------------------- randomness, time */

int wt_rand_bytes(unsigned char *out, size_t n)
{
    if (!n)
        return 0;
    return WI(BCryptGenRandom)(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
}

static wt_u64 g_rng;

int wt_rand_u32(void)
{
    wt_u64 x = g_rng;

    if (!x) {
        if (wt_rand_bytes((unsigned char *)&x, sizeof x) < 0)
            x = wt_now_ms() ^ 0x9e3779b97f4a7c15ULL;
        if (!x)
            x = 0x2545f4914f6cdd1dULL;
    }
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    g_rng = x;
    return (int)(wt_u32)((x * 0x2545f4914f6cdd1dULL) >> 32);
}

uint64_t wt_now_ms(void) { return (uint64_t)WI(GetTickCount64)(); }

uint64_t wt_epoch_ms(void)
{
    FILETIME ft;
    wt_u64 t;

    WI(GetSystemTimeAsFileTime)(&ft);
    t = ((wt_u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (t - 116444736000000000ULL) / 10000ULL;
}

void *wt_alloc(size_t n)
{
    return WI(HeapAlloc)(WI(GetProcessHeap)(), HEAP_ZERO_MEMORY, n);
}

void wt_free(void *p)
{
    if (p)
        WI(HeapFree)(WI(GetProcessHeap)(), 0, p);
}

void wt_sleep_ms(DWORD ms) { WI(Sleep)(ms); }
