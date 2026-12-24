/*
 * wt_buf.c -- growable contiguous FIFO.
 *
 * Every data path in the engine queues bytes in one of these. Callers enforce
 * the engine's high-water marks before calling wb_put; wb_reserve only fails
 * when the process is out of memory.
 */
#include "wt.h"

void wb_init(wt_buf *b)
{
    b->p = NULL;
    b->cap = b->off = b->len = 0;
}

void wb_free(wt_buf *b)
{
    if (b->p)
        WI(HeapFree)(WI(GetProcessHeap)(), 0, b->p);
    wb_init(b);
}

size_t wb_len(const wt_buf *b) { return b->len; }

unsigned char *wb_data(const wt_buf *b) { return b->p ? b->p + b->off : NULL; }

int wb_reserve(wt_buf *b, size_t extra)
{
    size_t need = b->len + extra, ncap;
    unsigned char *np;

    if (b->cap - b->off >= need)
        return 0;
    /* Sliding back to offset 0 is enough as long as nothing ever grows past cap. */
    if (b->p && need <= b->cap) {
        memmove(b->p, b->p + b->off, b->len);
        b->off = 0;
        return 0;
    }
    ncap = b->cap ? b->cap : 4096;
    while (ncap < need)
        ncap *= 2;
    if (!b->p) {
        np = (unsigned char *)WI(HeapAlloc)(WI(GetProcessHeap)(), HEAP_ZERO_MEMORY, ncap);
        if (!np)
            return -1;
        b->p = np;
        b->off = 0;
    } else if (b->off == 0) {
        np = (unsigned char *)WI(HeapReAlloc)(WI(GetProcessHeap)(), 0, b->p, ncap);
        if (!np)
            return -1;
        b->p = np;
    } else {
        np = (unsigned char *)WI(HeapAlloc)(WI(GetProcessHeap)(), 0, ncap);
        if (!np)
            return -1;
        if (b->len)
            memcpy(np, b->p + b->off, b->len);
        WI(HeapFree)(WI(GetProcessHeap)(), 0, b->p);
        b->p = np;
        b->off = 0;
    }
    b->cap = ncap;
    return 0;
}

int wb_put(wt_buf *b, const void *src, size_t n)
{
    if (!n)
        return 0;
    if (wb_reserve(b, n) < 0)
        return -1;
    memcpy(b->p + b->off + b->len, src, n);
    b->len += n;
    return 0;
}

void wb_consume(wt_buf *b, size_t n)
{
    if (n >= b->len)
        n = b->len;
    b->off += n;
    b->len -= n;
    if (!b->len)
        b->off = 0;
}

void wb_reset(wt_buf *b)
{
    b->off = 0;
    b->len = 0;
}
