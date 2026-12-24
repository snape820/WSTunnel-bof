/*
 * wt_persist.c -- keeping the engine alive after go() returns.
 *
 * Beacon frees a BOF's image once its entry point returns, so nothing may run
 * from that image afterwards. go() instead makes a private copy of the whole
 * image in one VirtualAlloc block, fixes the absolute addresses inside the
 * copy, and hands the copy to a threadpool callback. One block:
 *
 *   + 0          one page holding a 39-byte stub, the threadpool callback
 *   + 0x1000     the image copy; the code pages are made read-and-execute
 *   + image      the wt_start record the stub hands to wt_worker_main
 *
 * When the worker returns it hands back the block's base, and the stub tail-
 * jumps to VirtualFree on it. Nothing of the engine outlives that.
 *
 * tools/coff_layout.py writes g_layout after linking: where wt_anchor sits in
 * the image, how much of the image is code, and the image size. The code must
 * be the first section and start at offset 0, which is how beacon (and every
 * other BOF loader) maps an object file. Nothing else about section placement
 * is assumed: every fix below is relative to the anchor.
 */
#include "wt.h"

#define WT_PAGE 0x1000
#define PAGE_UP(n) (((size_t)(n) + WT_PAGE - 1) & ~(size_t)(WT_PAGE - 1))
#define WT_LAYOUT_MAGIC 0x31544C57   /* "WLT1" */
#define WT_SECTION_PAD 16            /* most a loader pads between sections */

typedef struct {
    uint32_t anchor_rva;   /* offset of wt_anchor from the start of the image */
    uint32_t text_size;    /* bytes of code from the start of the image */
    uint32_t image_size;   /* every section, as the loader maps them */
    uint32_t magic;
} wt_layout;

/* Patched by the build. const puts it in read-only data, where nothing can
   overwrite it and where it stays writable-free when the copy is protected.
   It is read through wt_layout() so the compiler cannot fold the unpatched
   zeroes into the checks below. */
__attribute__((section(".rdata"), used))
const wt_layout g_layout = { 0, 0, 0, WT_LAYOUT_MAGIC };

static uint32_t layout_field(size_t off)
{
    return *(const volatile uint32_t *)((const unsigned char *)&g_layout + off);
}

/* A byte inside the code section, to measure every other address from. It is
   declared as an untyped object: as an array the compiler would object to
   the copy below starting "before" it. */
extern const void wt_anchor;

/* Through an asm barrier, so the compiler cannot "prove" that the copy below
   reaches further than the one byte it knows about. */
static const unsigned char *anchor_address(void)
{
    const unsigned char *p = (const unsigned char *)&wt_anchor;

    __asm__("" : "+r"(p));
    return p;
}

__asm__(".text\n"
        ".globl wt_anchor\n"
        "wt_anchor: .byte 0xA5\n");

/* ---------------------------------------------------------- control block */

void wt_ctl_init(wt_ctl *ctl)
{
    memset(ctl, 0, sizeof *ctl);
    WI(InitializeSRWLock)(&ctl->lock);
}

void wt_ctl_log(wt_ctl *ctl, const char *fmt, ...)
{
    char line[WT_LOG_LINE];
    va_list ap;
    int idx, debug;

    if (!ctl)
        return;
    va_start(ap, fmt);
    wt_vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    WI(AcquireSRWLockExclusive)(&ctl->lock);
    idx = (int)(ctl->log_count % WT_LOG_LINES);
    memcpy(ctl->log[idx], line, strlen(line) + 1);
    ctl->log_count++;
    ctl->log_idx = (LONG)(ctl->log_count % WT_LOG_LINES);
    debug = ctl->debug;
    WI(ReleaseSRWLockExclusive)(&ctl->lock);
    /* The only Beacon call the engine thread ever makes, and only with --debug. */
    if (debug)
        WI(BeaconPrintf)(CALLBACK_OUTPUT, "[wstunnel] %s\n", line);
}

void wt_ctl_stat(wt_ctl *ctl, int idx, const char *fmt, ...)
{
    va_list ap;

    if (!ctl || idx < 0 || idx >= WT_NSTAT)
        return;
    WI(AcquireSRWLockExclusive)(&ctl->lock);
    va_start(ap, fmt);
    wt_vsnprintf(ctl->lines[idx], WT_STAT_LEN, fmt, ap);
    va_end(ap);
    WI(ReleaseSRWLockExclusive)(&ctl->lock);
}

int wt_ctl_line(wt_ctl *ctl, int idx, char *buf, size_t cap)
{
    int n = -1;

    if (!ctl || idx < 0 || idx >= WT_NSTAT || !cap)
        return -1;
    buf[0] = 0;
    WI(AcquireSRWLockExclusive)(&ctl->lock);
    if (ctl->lines[idx][0]) {
        n = (int)strlen(ctl->lines[idx]);
        if ((size_t)n >= cap)
            n = (int)cap - 1;
        memcpy(buf, ctl->lines[idx], (size_t)n);
        buf[n] = 0;
    }
    WI(ReleaseSRWLockExclusive)(&ctl->lock);
    return n;
}

void wt_ctl_count(wt_ctl *ctl, uint64_t tx, uint64_t rx)
{
    WI(AcquireSRWLockExclusive)(&ctl->lock);
    ctl->sessions++;
    ctl->tx_bytes += tx;
    ctl->rx_bytes += rx;
    WI(ReleaseSRWLockExclusive)(&ctl->lock);
}

void wt_ctl_fail(wt_ctl *ctl, const char *msg)
{
    size_t n = strlen(msg);

    if (n >= sizeof ctl->err)
        n = sizeof ctl->err - 1;
    WI(AcquireSRWLockExclusive)(&ctl->lock);
    memcpy(ctl->err, msg, n);
    ctl->err[n] = 0;
    WI(ReleaseSRWLockExclusive)(&ctl->lock);
}

void wt_ctl_set_state(wt_ctl *ctl, LONG state)
{
    WI(AcquireSRWLockExclusive)(&ctl->lock);
    ctl->state = state;
    WI(ReleaseSRWLockExclusive)(&ctl->lock);
}

/* ---------------------------------------------------------- private copy */

/*
 * x64, the threadpool callback. rcx = instance, rdx = wt_start *st.
 *   sub   rsp, 28h              room for the call and 16-byte alignment
 *   mov   rax, [rdx]            st->worker
 *   mov   rcx, rdx              st
 *   call  rax                   returns st->block
 *   xor   edx, edx
 *   mov   rcx, rax              block
 *   mov   r8d, 8000h            MEM_RELEASE
 *   add   rsp, 28h
 *   mov   rax, VirtualFree
 *   jmp   rax                   frees the code it is leaving and returns 1
 * No non-volatile register is touched, so the threadpool never knows.
 */
static void write_stub(unsigned char *p, const void *free_fn)
{
    static const unsigned char code[27] = {
        0x48, 0x83, 0xEC, 0x28,
        0x48, 0x8B, 0x02,
        0x48, 0x8B, 0xCA,
        0xFF, 0xD0,
        0x33, 0xD2,
        0x48, 0x89, 0xC1,
        0x41, 0xB8, 0x00, 0x80, 0x00, 0x00,
        0x48, 0x83, 0xC4, 0x28
    };

    memcpy(p, code, sizeof code);
    p[27] = 0x48;
    p[28] = 0xB8;                        /* mov rax, imm64 */
    memcpy(p + 29, &free_fn, 8);
    p[37] = 0xFF;
    p[38] = 0xE0;                        /* jmp rax */
}

void *wt_persist_spawn(wt_ctl *ctl, const wt_cfg *cfg, char *err, size_t ecap)
{
    const unsigned char *old;
    unsigned char *block, *nb;
    wt_start *st;
    SIZE_T total, rx_bytes;
    DWORD prot;
    size_t off, img_bytes;
    uint64_t delta;
    uint32_t anchor_rva, text_size, image_size;

    anchor_rva = layout_field(0);
    text_size = layout_field(4);
    image_size = layout_field(8);
    if (layout_field(12) != WT_LAYOUT_MAGIC || !image_size || !anchor_rva ||
        anchor_rva >= text_size || text_size > image_size) {
        wt_snprintf(err, ecap, "the object file was not processed by tools/coff_layout.py");
        return NULL;
    }
    old = anchor_address() - anchor_rva;
    img_bytes = PAGE_UP(image_size);
    rx_bytes = PAGE_UP(text_size + WT_SECTION_PAD);
    total = WT_PAGE + img_bytes + PAGE_UP(sizeof(wt_start));
    if (rx_bytes > img_bytes) {
        wt_snprintf(err, ecap, "code section larger than the image");
        return NULL;
    }

    block = (unsigned char *)WI(VirtualAlloc)(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!block) {
        wt_snprintf(err, ecap, "VirtualAlloc failed (%lu bytes): error %lu", (unsigned long)total,
                    (unsigned long)WI(GetLastError)());
        return NULL;
    }
    nb = block + WT_PAGE;
    memcpy(nb, old, image_size);

    /* The loader resolved every pointer in the image before go() ran. Each one
       that points into the image moves by the same distance the copy did.
       Relative offsets inside the code need nothing. Step by four so a loader
       that pads sections oddly cannot hide a pointer between steps. */
    delta = (uint64_t)(nb - old);
    for (off = ((size_t)text_size + 3) & ~(size_t)3; off + 8 <= image_size; off += 4) {
        uint64_t v;
        memcpy(&v, nb + off, 8);
        if (v >= (uint64_t)old && v < (uint64_t)old + image_size) {
            v += delta;
            memcpy(nb + off, &v, 8);
        }
    }

    st = (wt_start *)(nb + img_bytes);
    st->worker = (wt_worker_fn)(nb + ((unsigned char *)wt_worker_main - old));
    st->block = block;
    st->ctl = ctl;
    memcpy(&st->cfg, cfg, sizeof *cfg);

    write_stub(block, (const void *)WI(VirtualFree));
    if (!WI(VirtualProtect)(block, WT_PAGE, PAGE_EXECUTE_READ, &prot) ||
        !WI(VirtualProtect)(nb, rx_bytes, PAGE_EXECUTE_READ, &prot)) {
        wt_snprintf(err, ecap, "VirtualProtect failed: error %lu", (unsigned long)WI(GetLastError)());
        WI(VirtualFree)(block, 0, MEM_RELEASE);
        return NULL;
    }
    if (!WI(TrySubmitThreadpoolCallback)((PTP_SIMPLE_CALLBACK)block, st, NULL)) {
        wt_snprintf(err, ecap, "TrySubmitThreadpoolCallback failed: error %lu", (unsigned long)WI(GetLastError)());
        WI(VirtualFree)(block, 0, MEM_RELEASE);
        return NULL;
    }
    return block;
}
