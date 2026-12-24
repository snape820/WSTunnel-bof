/*
 * native_unit.c -- fast unit tests for the BOF's pure modules, as a normal program.
 *
 *   x86_64-w64-mingw32-gcc -O2 -Wall -Iinclude -o build/native_unit.exe test/native_unit.c -lws2_32 -lbcrypt -lsecur32 -lcrypt32
 *   build/native_unit.exe
 *
 * The module sources are #included so the tests can reach static helpers, and
 * the import table is filled with the real functions. The same checks are also
 * compiled into the BOF as its selftest (src/wt_bof.c), which proves they hold
 * inside a loaded object file; this program is for debugging them.
 */
#include "../src/wt.h"

#include "../src/wt_libc.c"
#include "../src/wt_buf.c"
#include "../src/wt_crypto.c"
#include "../src/wt_json.c"
#include "../src/wt_jwt.c"
#include "../src/wt_ws.c"
#include "../src/wt_socks5.c"
#include "../src/wt_args.c"
#include "../src/wt_tls.c"

#include <stdio.h>
#include <stdlib.h>

void *g_imp[WI_N];

/* Stand-ins for beacon's API; the real ones are dll-imports and cannot be defined here. */
static void stub_BeaconOutput(int type, const char *data, int len) { (void)type; printf("%.*s", len, data); }
static void stub_BeaconPrintf(int type, const char *fmt, ...) { va_list ap; (void)type; va_start(ap, fmt); vprintf(fmt, ap); va_end(ap); }
static void stub_BeaconDataParse(datap *p, char *b, int s) { (void)p; (void)b; (void)s; }
static int stub_BeaconDataInt(datap *p) { (void)p; return 0; }
static char *stub_BeaconDataExtract(datap *p, int *n) { (void)p; (void)n; return NULL; }
static BOOL stub_BeaconAddValue(const char *k, void *v) { (void)k; (void)v; return TRUE; }
static void *stub_BeaconGetValue(const char *k) { (void)k; return NULL; }
static BOOL stub_BeaconRemoveValue(const char *k) { (void)k; return TRUE; }

void wt_fill_imports(void)
{
#define WT_FILL_(lib, fn) g_imp[WI_##fn] = (void *)fn;
#define WT_FILL_B_(fn) g_imp[WI_##fn] = (void *)stub_##fn;
    WT_WIN_IMPORTS(WT_FILL_)
    WT_BEACON_IMPORTS(WT_FILL_B_)
#undef WT_FILL_
#undef WT_FILL_B_
}

static int failures;

static void check(int ok, const char *what, const char *detail)
{
    if (!ok)
        failures++;
    printf("  [%s] %s%s%s\n", ok ? "ok" : "FAIL", what, ok ? "" : ": ", ok ? "" : detail);
}

static void hex(const unsigned char *p, size_t n, char *out, size_t cap)
{
    size_t i;
    for (i = 0; i < n && 2 * i + 2 < cap; i++)
        snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static void test_argument_regressions(void)
{
    wt_cfg cfg;
    char err[512];
    const char *partial[] = {
        "ws://127.0.0.1:9 -L socks5://127.0.0.1:1080?login=alice",
        "ws://127.0.0.1:9 -R http://127.0.0.1:1080?password=secret"
    };
    const char *inline_proxy =
        "ws://127.0.0.1:9 -L tcp://127.0.0.1:12345:127.0.0.1:80 "
        "--http-proxy=127.0.0.1:8080 --http-proxy-password=secret --http-proxy-login=alice";
    SYSTEM_INFO si;
    SIZE_T page;
    unsigned char *guard;
    DWORD old_prot;
    char *short_opt;
    const char *iv;
    size_t i, n;

    i = (size_t)wt_args_parse(inline_proxy, &cfg, err, sizeof err);
    check(i == 0 && !strcmp(cfg.proxy_user, "alice") && !strcmp(cfg.proxy_pass, "secret"),
          "inline upstream proxy login and password", err);
    i = (size_t)wt_args_parse("wss://127.0.0.1:9 -P 'quoted-prefix' -R socks5://127.0.0.1:1080",
                              &cfg, err, sizeof err);
    check(i == 0 && !strcmp(cfg.path_prefix, "quoted-prefix"),
          "single-quoted path prefix as typed in a Beacon console", err);
    for (i = 0; i < sizeof partial / sizeof partial[0]; i++) {
        int rc = wt_args_parse(partial[i], &cfg, err, sizeof err);
        check(rc < 0 && strstr(err, "supplied together"), "partial listener credentials rejected", err);
    }

    /* Put the option's NUL on the last accessible byte. A long-option memcmp
       without a length check faults here instead of passing by accident. */
    GetSystemInfo(&si);
    page = si.dwPageSize;
    guard = (unsigned char *)VirtualAlloc(NULL, page * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    check(guard != NULL, "guard-page allocation", "");
    if (!guard)
        return;
    check(VirtualProtect(guard + page, (DWORD)page, PAGE_NOACCESS, &old_prot) != 0,
          "guard-page protection", "");
    n = 3; /* --t */
    short_opt = (char *)guard + page - n - 1;
    memcpy(short_opt, "--t", n + 1);
    check(!match_opt(short_opt, 0, "tls-verify-certificate", &iv),
          "short long-option cannot over-read", "");
    VirtualProtect(guard + page, (DWORD)page, old_prot, &old_prot);
    VirtualFree(guard, 0, MEM_RELEASE);
}

static SECURITY_STATUS WINAPI incomplete_isc(
    PCredHandle cred, PCtxtHandle ctx, SEC_WCHAR *target, ULONG req, ULONG reserved1,
    ULONG drep, PSecBufferDesc input, ULONG reserved2, PCtxtHandle newctx,
    PSecBufferDesc output, PULONG attr, PTimeStamp expiry)
{
    (void)cred; (void)ctx; (void)target; (void)req; (void)reserved1; (void)drep;
    (void)reserved2; (void)newctx; (void)output; (void)attr; (void)expiry;
    input->pBuffers[1].BufferType = SECBUFFER_MISSING;
    input->pBuffers[1].cbBuffer = 125;
    return SEC_E_INCOMPLETE_MESSAGE;
}

static void test_tls_incomplete_message_retains_input(void)
{
    unsigned char original[180];
    wt_tls tls;
    wt_buf in, out;
    void *saved;
    char err[128];
    size_t i;
    int rc;

    for (i = 0; i < sizeof original; i++)
        original[i] = (unsigned char)i;
    memset(&tls, 0, sizeof tls);
    tls.first_done = 1;
    tls.have_ctx = 1;
    wb_init(&in);
    wb_init(&out);
    wb_put(&in, original, sizeof original);
    saved = g_imp[WI_InitializeSecurityContextW];
    g_imp[WI_InitializeSecurityContextW] = (void *)incomplete_isc;
    rc = wt_tls_handshake(&tls, &in, &out, err, sizeof err);
    g_imp[WI_InitializeSecurityContextW] = saved;
    check(rc == 0 && wb_len(&in) == sizeof original &&
          !memcmp(wb_data(&in), original, sizeof original),
          "incomplete TLS message retains all buffered input", "");
    wb_free(&in);
    wb_free(&out);
}

int main(void)
{
    unsigned char md[32];
    char got[1024];
    wt_buf out;

    wt_fill_imports();

    wt_sha1("abc", 3, md);
    hex(md, 20, got, sizeof got);
    check(!strcmp(got, "a9993e364706816aba3e25717850c26c9cd0d89d"), "sha-1", got);

    wt_sha256("abc", 3, md);
    hex(md, 32, got, sizeof got);
    check(!strcmp(got, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha-256", got);

    wt_hmac_sha256("key", 3, "The quick brown fox jumps over the lazy dog", 43, md);
    hex(md, 32, got, sizeof got);
    check(!strcmp(got, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"), "hmac-sha256", got);

    wb_init(&out);
    ws_put_frame(&out, WS_BINARY, "abc", 3, 0);
    check(wb_len(&out) == 5 && wb_data(&out)[0] == 0x82 && wb_data(&out)[1] == 3 && !memcmp(wb_data(&out) + 2, "abc", 3),
          "small binary frame", "");
    wb_free(&out);

    test_argument_regressions();
    test_tls_incomplete_message_retains_input();

    printf("%s (%d failed)\n", failures ? "FAILED" : "all passed", failures);
    return failures ? 1 : 0;
}
