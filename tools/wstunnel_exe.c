/*
 * wstunnel_exe.c -- foreground console build of the same tunnel engine as the BOF.
 *
 * This file is linked only into wstunnel.exe. It supplies the Beacon API stubs and
 * import table normally supplied by Beacon, then calls wt_worker_main synchronously.
 * Press Ctrl+C to stop the engine and close its sockets.
 */
#include "../src/wt.h"

#include <stdio.h>

void *g_imp[WI_N];

static void exe_BeaconOutput(int type, const char *data, int len)
{
    (void)type;
    if (len > 0)
        fwrite(data, 1, (size_t)len, stdout);
    if (len > 0 && data[len - 1] != '\n')
        fputc('\n', stdout);
    fflush(stdout);
}

static void exe_BeaconPrintf(int type, const char *fmt, ...)
{
    va_list ap;
    (void)type;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
}

static void exe_BeaconDataParse(datap *p, char *b, int s) { (void)p; (void)b; (void)s; }
static int exe_BeaconDataInt(datap *p) { (void)p; return 0; }
static char *exe_BeaconDataExtract(datap *p, int *n) { (void)p; (void)n; return NULL; }
static BOOL exe_BeaconAddValue(const char *k, void *v) { (void)k; (void)v; return TRUE; }
static void *exe_BeaconGetValue(const char *k) { (void)k; return NULL; }
static BOOL exe_BeaconRemoveValue(const char *k) { (void)k; return TRUE; }

void wt_fill_imports(void)
{
#define WT_FILL_(lib, fn) g_imp[WI_##fn] = (void *)fn;
#define WT_FILL_B_(fn) g_imp[WI_##fn] = (void *)exe_##fn;
    WT_WIN_IMPORTS(WT_FILL_)
    WT_BEACON_IMPORTS(WT_FILL_B_)
#undef WT_FILL_
#undef WT_FILL_B_
}

static wt_ctl *g_console_ctl;

static BOOL WINAPI console_stop(DWORD type)
{
    if ((type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) && g_console_ctl) {
        g_console_ctl->stop = 1;
        return TRUE;
    }
    return FALSE;
}

/* main() has already applied Windows argument unquoting. Quote an argument again
   only where the BOF tokenizer needs it, escaping embedded double quotes. */
static char *join_args(int argc, char **argv)
{
    size_t need = 1, i, j;
    char *out, *d;

    for (i = 1; i < (size_t)argc; i++) {
        const char *a = argv[i];
        int quote = !a[0] || strpbrk(a, " \t\"") != NULL;
        need += strlen(a) + (quote ? 2 : 0) + 1;
        for (j = 0; a[j]; j++)
            if (a[j] == '"')
                need++;
        if (need > 4096)
            return NULL;
    }
    out = (char *)wt_alloc(need);
    if (!out)
        return NULL;
    d = out;
    for (i = 1; i < (size_t)argc; i++) {
        const char *a = argv[i];
        int quote = !a[0] || strpbrk(a, " \t\"") != NULL;
        if (d != out)
            *d++ = ' ';
        if (quote)
            *d++ = '"';
        for (j = 0; a[j]; j++) {
            if (a[j] == '"')
                *d++ = '\\';
            *d++ = a[j];
        }
        if (quote)
            *d++ = '"';
    }
    *d = 0;
    return out;
}

static void print_usage(void)
{
    char text[4096];
    wt_args_usage(text, sizeof text);
    printf("%s\n", text);
    printf("Standalone EXE: runs in the foreground; press Ctrl+C to stop.\n");
}

int main(int argc, char **argv)
{
    wt_cfg cfg;
    wt_ctl ctl;
    wt_start st;
    char *cmdline, err[512], summary[1024];
    int rc, result = 1;

    wt_fill_imports();
    cmdline = join_args(argc, argv);
    if (!cmdline) {
        fprintf(stderr, "wstunnel: command line too long or out of memory\n");
        return 2;
    }
    rc = wt_args_parse(cmdline, &cfg, err, sizeof err);
    if (rc == WT_ARGS_HELP) {
        print_usage();
        wt_free(cmdline);
        return 0;
    }
    if (rc < 0) {
        fprintf(stderr, "wstunnel: %s\n", err);
        wt_free(cmdline);
        return 2;
    }

    wt_args_summary(&cfg, summary, sizeof summary);
    printf("wstunnel: starting: %s\n", summary);
    printf("wstunnel: foreground test mode; press Ctrl+C to stop\n");
    fflush(stdout);

    wt_ctl_init(&ctl);
    ctl.debug = 1;                 /* route ordinary engine logs to this console */
    ctl.started_ms = wt_epoch_ms();
    ctl.done_event = WI(CreateEventW)(NULL, TRUE, FALSE, NULL);
    if (!ctl.done_event) {
        fprintf(stderr, "wstunnel: CreateEvent failed (%lu)\n", (unsigned long)WI(GetLastError)());
        wt_free(cmdline);
        return 2;
    }
    wt_ctl_set_state(&ctl, WT_STATE_STARTING);
    g_console_ctl = &ctl;
    SetConsoleCtrlHandler(console_stop, TRUE);

    memset(&st, 0, sizeof st);
    st.worker = wt_worker_main;
    st.block = NULL;
    st.ctl = &ctl;
    st.cfg = cfg;
    wt_worker_main(&st);           /* synchronous: no relocated image in EXE mode */

    SetConsoleCtrlHandler(console_stop, FALSE);
    g_console_ctl = NULL;
    WI(CloseHandle)(ctl.done_event);
    if (ctl.err[0])
        fprintf(stderr, "wstunnel: %s\n", ctl.err);
    else
        result = 0;
    printf("wstunnel: stopped; %lld sessions, sent %llu bytes, received %llu bytes\n",
           (long long)ctl.sessions, (unsigned long long)ctl.tx_bytes,
           (unsigned long long)ctl.rx_bytes);
    wt_free(cmdline);
    return result;
}
