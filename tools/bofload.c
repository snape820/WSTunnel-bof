/*
 * bofload.c -- loads a Beacon Object File the way beacon does, for testing.
 *
 *   bofload.exe [--align N] [--after cc|noaccess|reuse] [--quiet] dist/wstunnel.x64.o COMMAND...
 *
 *     run "wss://host:443 -R socks5://0.0.0.0:1080"   start (or replace) the engine
 *     status [log] | stop | selftest | usage
 *     raw ENTRY "text"      call any entry point with a plain string argument
 *     rawn ENTRY "text"     same, but with no NUL and a guard page after the input
 *     sleep MS              wait
 *     echo TEXT             print a marker on stdout
 *     waitfile PATH         wait until PATH exists (used by test/run_tests.py)
 *     vmstat                print "VM <bytes>": committed private memory, not counting
 *                            the object images this loader keeps on purpose (see --after)
 *     vmx                   list private executable memory regions (VMX ...): the
 *                            engine's own block is the only one while it runs
 *     vmr                   list every private committed region by size (VMR ...)
 *
 * Each COMMAND that needs code loads a fresh copy of the object file, exactly
 * as beacon_inline_execute does, calls the entry point, and then does what
 * beacon does when the entry point returns: the image is gone. --after says
 * what "gone" means:
 *   cc        (default) the pages stay mapped but are filled with 0xCC, so
 *             code that still runs out of the old image stops at once and
 *             stale data reads return garbage that is easy to spot
 *   noaccess  the pages are made inaccessible: any touch is a fault
 *   reuse     the memory is released, so the next load most likely lands on
 *             the same address: the worst case, where stale pointers would
 *             silently read a different BOF
 * The import slots are treated the same way.
 *
 * --align N pads every section to a multiple of N when mapping, the way some
 * loaders do; the BOF must not care.
 *
 * --root-ca FILE is for the tests of --tls-verify-certificate. It changes nothing
 * in the object and nothing in the system's certificate stores: the object's one
 * chain-building import is resolved to a call that starts from a chain engine of
 * this process, whose only trust anchor is the DER certificate in FILE. What
 * windows then decides about the server certificate is the real decision.
 *
 * The engine's output and beacon's are printed on stdout, one line per
 * BeaconOutput call. Loader diagnostics go to stderr. The exit code is 0, or
 * the exception code (with bit 30 set) if the process died.
 */
#include <windows.h>
#include <wincrypt.h>
#include <fcntl.h>
#include <io.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>

#pragma pack(push, 1)
typedef struct {
    uint16_t Machine, NumberOfSections;
    uint32_t TimeDateStamp, PointerToSymbolTable, NumberOfSymbols;
    uint16_t SizeOfOptionalHeader, Characteristics;
} COFF_HDR;
typedef struct {
    uint8_t Name[8];
    uint32_t VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData, PointerToRelocations, PointerToLinenumbers;
    uint16_t NumberOfRelocations, NumberOfLinenumbers;
    uint32_t Characteristics;
} COFF_SEC;
typedef struct {
    uint8_t Name[8];
    uint32_t Value;
    int16_t SectionNumber;
    uint16_t Type;
    uint8_t StorageClass, NumberOfAuxSymbols;
} COFF_SYM;
typedef struct { uint32_t VirtualAddress, SymbolTableIndex; uint16_t Type; } COFF_REL;
#pragma pack(pop)

typedef struct { char *original, *buffer; int length, size; } datap;

#define CALLBACK_OUTPUT 0x0
#define CALLBACK_ERROR 0x0d

enum { AFTER_CC, AFTER_NOACCESS, AFTER_REUSE };
static const char *obj_path;
static int opt_align = 1, opt_quiet, after = AFTER_CC, n_slots_live;
static unsigned load_count;

/* ------------------------------------------------------------- beacon api */

static void BeaconOutput(int type, const char *data, int len)
{
    if (type == CALLBACK_ERROR)
        fputs("[error] ", stdout);
    fwrite(data, 1, (size_t)len, stdout);
    if (len && data[len - 1] != '\n')
        fputc('\n', stdout);
    fflush(stdout);
}

static void BeaconPrintf(int type, const char *fmt, ...)
{
    char buf[4096];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    BeaconOutput(type, buf, n < 0 ? 0 : n);
}

static void BeaconDataParse(datap *p, char *buffer, int size)
{
    p->original = p->buffer = buffer;
    p->length = p->size = size;
}

static int BeaconDataInt(datap *p)
{
    int v = 0;
    if (p->length >= 4) {
        memcpy(&v, p->buffer, 4);
        p->buffer += 4;
        p->length -= 4;
    }
    return v;
}

/* Beacon's Extract consumes bof_pack's four-byte length prefix. For "z" and
   "Z" that length includes the terminator; it never points at the prefix. */
static char *BeaconDataExtract(datap *p, int *num)
{
    uint32_t len;
    char *r;

    if (!p || p->length < 4)
        return NULL;
    memcpy(&len, p->buffer, sizeof len);
    if ((uint64_t)len > (uint64_t)(p->length - 4)) {
        p->buffer = NULL;
        p->length = 0;
        return NULL;
    }
    p->buffer += 4;
    p->length -= 4;
    r = p->buffer;
    if (num)
        *num = (int)len;
    p->buffer += len;
    p->length -= (int)len;
    return r;
}

/* beacon's key/value store: survives every BOF load. Beacon hashes the key,
   so it keeps nothing that points into a BOF; neither does this. */
#define KV_MAX_KEY 64
static struct { char key[KV_MAX_KEY]; void *value; } kv[32];
static int nkv;

static BOOL BeaconAddValue(const char *key, void *ptr)
{
    int i;
    for (i = 0; i < nkv; i++)
        if (!strcmp(kv[i].key, key)) {
            kv[i].value = ptr;
            return TRUE;
        }
    if (nkv >= (int)(sizeof kv / sizeof kv[0]))
        return FALSE;
    strncpy(kv[nkv].key, key, KV_MAX_KEY - 1);
    kv[nkv].value = ptr;
    nkv++;
    return TRUE;
}

static void *BeaconGetValue(const char *key)
{
    int i;
    for (i = 0; i < nkv; i++)
        if (!strcmp(kv[i].key, key))
            return kv[i].value;
    return NULL;
}

static BOOL BeaconRemoveValue(const char *key)
{
    int i;
    for (i = 0; i < nkv; i++)
        if (!strcmp(kv[i].key, key)) {
            kv[i] = kv[nkv - 1];
            nkv--;
            return TRUE;
        }
    return FALSE;
}

typedef void (*entry_fn)(char *, int);

static const struct { const char *name; void *fn; } beacon_api[] = {
    { "BeaconOutput", (void *)BeaconOutput },
    { "BeaconPrintf", (void *)BeaconPrintf },
    { "BeaconDataParse", (void *)BeaconDataParse },
    { "BeaconDataInt", (void *)BeaconDataInt },
    { "BeaconDataExtract", (void *)BeaconDataExtract },
    { "BeaconAddValue", (void *)BeaconAddValue },
    { "BeaconGetValue", (void *)BeaconGetValue },
    { "BeaconRemoveValue", (void *)BeaconRemoveValue },
};

/* ------------------------------------------------------------------ crash */

static LONG WINAPI on_crash(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == DBG_PRINTEXCEPTION_C || code == 0x406D1388 /* SetThreadName */)
        return EXCEPTION_CONTINUE_SEARCH;
    fprintf(stderr, "bofload: exception %08lX at %p accessing %p (after %u load(s))\n",
            code, ep->ExceptionRecord->ExceptionAddress, (void *)(uintptr_t)ep->ExceptionRecord->ExceptionInformation[1],
            load_count);
    fflush(stderr);
    TerminateProcess(GetCurrentProcess(), code | 0x40000000u);
    return EXCEPTION_EXECUTE_HANDLER;
}

/* ------------------------------------------------------------------ loader */

static uint8_t *image;
static uint8_t *slots;
static size_t image_bytes;
static const char *root_ca_path;
static HCERTCHAINENGINE root_engine;

/* CERT_CHAIN_ENGINE_CONFIG as windows has it, spelled out because the header's version
   changes size with compile-time macros; windows takes any of those sizes, 64 to 88 */
typedef struct {
    DWORD cbSize;
    HCERTSTORE hRestrictedRoot, hRestrictedTrust, hRestrictedOther;
    DWORD cAdditionalStore;
    HCERTSTORE *rghAdditionalStore;
    DWORD dwFlags, dwUrlRetrievalTimeout, MaximumCachedCertificates, CycleDetectionModulus;
    HCERTSTORE hExclusiveRoot, hExclusiveTrustedPeople;
} ROOT_ENGINE_CONFIG;

/* The object asks for the chain of the server certificate; the same call goes to the
   engine that trusts the --root-ca certificate and nothing else. */
static BOOL WINAPI chain_from_test_root(HCERTCHAINENGINE engine, PCCERT_CONTEXT cert, LPFILETIME time,
                                        HCERTSTORE additional, PCERT_CHAIN_PARA para, DWORD flags,
                                        LPVOID reserved, PCCERT_CHAIN_CONTEXT *out)
{
    (void)engine;
    return CertGetCertificateChain(root_engine, cert, time, additional, para, flags, reserved, out);
}

static int make_root_engine(const char *path)
{
    unsigned char der[16384];
    size_t n;
    FILE *f = fopen(path, "rb");
    HCERTSTORE root, people;
    ROOT_ENGINE_CONFIG cfg;

    if (!f) {
        fprintf(stderr, "bofload: cannot open %s\n", path);
        return 0;
    }
    n = fread(der, 1, sizeof der, f);
    fclose(f);
    root = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    people = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!n || n == sizeof der || !root || !people ||
        !CertAddEncodedCertificateToStore(root, X509_ASN_ENCODING, der, (DWORD)n, CERT_STORE_ADD_ALWAYS, NULL)) {
        fprintf(stderr, "bofload: %s is not a DER certificate this loader can use (error %lu)\n", path, GetLastError());
        return 0;
    }
    memset(&cfg, 0, sizeof cfg);
    cfg.cbSize = sizeof cfg;
    cfg.hExclusiveRoot = root;
    cfg.hExclusiveTrustedPeople = people;
    if (!CertCreateCertificateChainEngine((PCERT_CHAIN_ENGINE_CONFIG)&cfg, &root_engine)) {
        fprintf(stderr, "bofload: cannot build a chain engine around %s (error %lu)\n", path, GetLastError());
        return 0;
    }
    return 1;
}

static const char *sym_name(const uint8_t *file, const COFF_SYM *s, const char *strtab)
{
    static char buf[512];
    uint32_t off;
    if (s->Name[0] || s->Name[1] || s->Name[2] || s->Name[3]) {
        memcpy(buf, s->Name, 8);
        buf[8] = 0;
    } else {
        memcpy(&off, s->Name + 4, 4);
        strncpy(buf, strtab + off, sizeof buf - 1);
        buf[sizeof buf - 1] = 0;
    }
    return buf;
}

static size_t align_up(size_t n)
{
    return (n + (size_t)opt_align - 1) & ~(size_t)(opt_align - 1);
}

/* Maps, relocates and resolves the object. Returns the entry point, or NULL. */
static entry_fn load_object(const char *entry_name)
{
    FILE *f;
    long size;
    uint8_t *file;
    const COFF_HDR *hdr;
    const COFF_SEC *secs;
    const COFF_SYM *syms, *sym;
    const char *strtab;
    size_t *rva;
    int *slot_of;
    int i, j, entry_idx = -1, n_slots = 0;
    void **slot_addr;
    entry_fn entry;

    f = fopen(obj_path, "rb");
    if (!f) {
        fprintf(stderr, "bofload: cannot open %s\n", obj_path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    file = (uint8_t *)malloc((size_t)size);
    if (!file || fread(file, 1, (size_t)size, f) != (size_t)size) {
        fprintf(stderr, "bofload: cannot read %s\n", obj_path);
        return NULL;
    }
    fclose(f);

    hdr = (const COFF_HDR *)file;
    if (hdr->Machine != 0x8664 || hdr->SizeOfOptionalHeader != 0) {
        fprintf(stderr, "bofload: not an x64 COFF object file\n");
        return NULL;
    }
    secs = (const COFF_SEC *)(file + sizeof *hdr);
    syms = (const COFF_SYM *)(file + hdr->PointerToSymbolTable);
    strtab = (const char *)(syms + hdr->NumberOfSymbols);

    rva = (size_t *)calloc(hdr->NumberOfSections + 1, sizeof *rva);
    slot_of = (int *)malloc((size_t)hdr->NumberOfSymbols * sizeof *slot_of);
    for (i = 0; i < hdr->NumberOfSections; i++)
        rva[i + 1] = align_up(rva[i] + secs[i].SizeOfRawData);
    image_bytes = align_up(rva[hdr->NumberOfSections]) + 64;
    for (i = 0; i < hdr->NumberOfSymbols; i++)
        slot_of[i] = -1;

    /* Pass 1: the entry point and how many imports there are.
       A symbol's record number counts the auxiliary records before it. */
    for (i = 0; i < hdr->NumberOfSymbols; i += 1 + syms[i].NumberOfAuxSymbols) {
        const char *name = sym_name(file, &syms[i], strtab);
        if (!strcmp(name, entry_name) && syms[i].SectionNumber > 0)
            entry_idx = i;
        if (syms[i].SectionNumber == 0 && !strncmp(name, "__imp_", 6))
            n_slots++;
    }
    if (entry_idx < 0) {
        fprintf(stderr, "bofload: no entry point %s\n", entry_name);
        return NULL;
    }
    n_slots_live = n_slots;

    image = (uint8_t *)VirtualAlloc(NULL, image_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    slots = (uint8_t *)VirtualAlloc(NULL, (size_t)n_slots * 8 + 8, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!image || !slots || !rva || !slot_of) {
        fprintf(stderr, "bofload: out of memory\n");
        return NULL;
    }
    slot_addr = (void **)slots;
    for (i = 0; i < hdr->NumberOfSections; i++)
        if (secs[i].PointerToRawData)
            memcpy(image + rva[i], file + secs[i].PointerToRawData, secs[i].SizeOfRawData);

    /* Pass 2: resolve imports into slots outside the image, as beacon does */
    for (i = j = 0; i < hdr->NumberOfSymbols; i += 1 + syms[i].NumberOfAuxSymbols) {
        const char *name = sym_name(file, &syms[i], strtab);
        if (syms[i].SectionNumber != 0 || strncmp(name, "__imp_", 6))
            continue;
        name += 6;
        slot_of[i] = j;
        if (!strncmp(name, "Beacon", 6)) {
            size_t k;
            for (k = 0; k < sizeof beacon_api / sizeof beacon_api[0]; k++)
                if (!strcmp(beacon_api[k].name, name))
                    break;
            if (k == sizeof beacon_api / sizeof beacon_api[0]) {
                fprintf(stderr, "bofload: this loader does not provide %s\n", name);
                return NULL;
            }
            slot_addr[j] = beacon_api[k].fn;
        } else {
            char lib[64], *fn = strchr(name, '$');
            HMODULE mod;
            if (!fn || (size_t)(fn - name) >= sizeof lib) {
            unknown:
                fprintf(stderr, "bofload: cannot resolve __imp_%s\n", name);
                return NULL;
            }
            memcpy(lib, name, (size_t)(fn - name));
            lib[fn - name] = 0;
            mod = LoadLibraryA(lib);
            if (!mod || !(slot_addr[j] = (void *)GetProcAddress(mod, fn + 1)))
                goto unknown;
            if (root_engine && !strcmp(name, "CRYPT32$CertGetCertificateChain"))
                slot_addr[j] = (void *)chain_from_test_root;
        }
        j++;
    }

    /* Pass 3: relocations */
    for (i = 0; i < hdr->NumberOfSections; i++) {
        const COFF_REL *rel = (const COFF_REL *)(file + secs[i].PointerToRelocations);
        for (j = 0; j < secs[i].NumberOfRelocations; j++, rel++) {
            uint8_t *p;
            uint64_t a;
            sym = &syms[rel->SymbolTableIndex];
            p = image + rva[i] + rel->VirtualAddress;
            if (sym->SectionNumber > 0) {
                a = (uint64_t)(image + rva[sym->SectionNumber - 1] + sym->Value);
            } else if (slot_of[rel->SymbolTableIndex] >= 0) {
                a = (uint64_t)&slot_addr[slot_of[rel->SymbolTableIndex]];
            } else {
                fprintf(stderr, "bofload: unresolved symbol %s\n", sym_name(file, sym, strtab));
                return NULL;
            }
            switch (rel->Type) {
            case 0x1: *(uint64_t *)p += a; break;                                   /* ADDR64 */
            case 0x3: *(uint32_t *)p += (uint32_t)(a - (uint64_t)image); break;      /* ADDR32NB */
            case 0x4: case 0x5: case 0x6: case 0x7: case 0x8: case 0x9:
                *(uint32_t *)p += (uint32_t)(a - (uint64_t)(p + 4 + rel->Type - 4));
                break;
            case 0xA: *(uint32_t *)p += (uint32_t)rva[sym->SectionNumber - 1]; break; /* SECTION */
            case 0xB: *(uint32_t *)p += sym->Value; break;                           /* SECREL */
            default:
                fprintf(stderr, "bofload: relocation type %u in section %d\n", rel->Type, i);
                return NULL;
            }
        }
    }
    if (!opt_quiet)
        fprintf(stderr, "bofload: load %u at %p, %zu bytes mapped\n", ++load_count, image, image_bytes);
    entry = (entry_fn)(image + rva[syms[entry_idx].SectionNumber - 1] + syms[entry_idx].Value);
    free(rva);
    free(slot_of);
    free(file);
    return entry;
}

/* What beacon does once the entry point returns: the image is no longer there. */
#define MAX_RETAINED 512
static struct { const uint8_t *base; SIZE_T bytes; } retained[MAX_RETAINED];
static unsigned n_retained;
static SIZE_T retained_bytes;

static void keep_count(const uint8_t *p, size_t bytes)
{
    /* what VirtualAlloc committed for this: the request rounded up to a page */
    bytes = (bytes + 0xFFF) & ~(size_t)0xFFF;
    if (!p || n_retained >= MAX_RETAINED)
        return;
    retained[n_retained].base = p;
    retained[n_retained].bytes = bytes;
    n_retained++;
    retained_bytes += bytes;
}

/* Bytes of the retained images inside one region of the address space. */
static SIZE_T retained_in(const uint8_t *base, SIZE_T region)
{
    SIZE_T bytes = 0;
    unsigned i;

    for (i = 0; i < n_retained; i++)
        if (retained[i].base >= base && retained[i].base < base + region && retained[i].bytes <= region)
            bytes += retained[i].bytes;
    return bytes > region ? region : bytes;
}

static void release_object(void)
{
    if (after == AFTER_REUSE) {
        VirtualFree(image, 0, MEM_RELEASE);
        VirtualFree(slots, 0, MEM_RELEASE);
    } else if (after == AFTER_NOACCESS) {
        /* kept committed on purpose: stale users must fault. vmstat leaves them out */
        keep_count(image, image_bytes);
        keep_count(slots, (size_t)n_slots_live * 8 + 8);
        VirtualProtect(image, image_bytes, PAGE_NOACCESS, &(DWORD){0});
        VirtualProtect(slots, 8, PAGE_NOACCESS, &(DWORD){0});
    } else {
        keep_count(image, image_bytes);
        keep_count(slots, (size_t)n_slots_live * 8 + 8);
        memset(image, 0xCC, image_bytes);
        memset(slots, 0xCC, (size_t)n_slots_live * 8);
    }
    image = NULL;
    slots = NULL;
}

/* ------------------------------------------------------------------- main */

static void call_go(const char *entry_name, const void *args, size_t len)
{
    entry_fn go = load_object(entry_name);
    if (!go)
        ExitProcess(2);
    go((char *)args, (int)len);
    release_object();
}

static void call_packed(int cmd, const char *text)
{
    uint8_t buf[8192];
    uint32_t size;
    size_t n;
    if (strlen(text) >= sizeof buf - 8) {
        fprintf(stderr, "bofload: argument too long\n");
        ExitProcess(2);
    }
    memcpy(buf, &cmd, 4);
    n = strlen(text) + 1;
    size = (uint32_t)n;
    memcpy(buf + 4, &size, 4);
    memcpy(buf + 8, text, n);
    call_go("go", buf, n + 8);
}

static size_t make_raw(const char *text, uint8_t *buf, size_t cap)
{
    size_t n = strlen(text) + 1;
    if (n > cap)
        n = cap;
    memcpy(buf, text, n);
    return n;
}

/* Exercise a raw argument with no NUL anywhere in its declared length. The next
   page is inaccessible, so reading even one byte beyond the input is a crash. */
static void call_raw_nonul(const char *entry, const char *text)
{
    SYSTEM_INFO si;
    SIZE_T page, n = strlen(text);
    uint8_t *mem, *arg;
    DWORD old_prot;

    GetSystemInfo(&si);
    page = si.dwPageSize;
    if (n >= page) {
        fprintf(stderr, "bofload: rawn argument too long\n");
        ExitProcess(2);
    }
    mem = (uint8_t *)VirtualAlloc(NULL, page * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!mem || !VirtualProtect(mem + page, (DWORD)page, PAGE_NOACCESS, &old_prot)) {
        fprintf(stderr, "bofload: cannot make rawn guard pages\n");
        ExitProcess(2);
    }
    arg = mem + page - n;
    memcpy(arg, text, n);
    call_go(entry, (char *)arg, (int)n);
    VirtualProtect(mem + page, (DWORD)page, old_prot, &old_prot);
    VirtualFree(mem, 0, MEM_RELEASE);
}

static void usage(void)
{
    fprintf(stderr, "usage: bofload [--align N] [--after cc|noaccess|reuse] [--quiet] [--root-ca FILE] FILE COMMAND...\n"
                    "  run \"ARGS\" | status [log] | stop | selftest | usage\n"
                    "  raw ENTRY \"TEXT\" | rawn ENTRY \"TEXT\" | sleep MS | echo TEXT\n");
    ExitProcess(1);
}

int main(int argc, char **argv)
{
    int i;

    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    AddVectoredExceptionHandler(1, on_crash);
    /* beacon's output goes out byte for byte: in text mode windows would turn the
       object's \r\n into \r\r\n and show a blank line after every line */
    _setmode(_fileno(stdout), _O_BINARY);
    for (i = 1; i < argc && argv[i][0] == '-'; i++) {
        if (!strcmp(argv[i], "--align") && i + 1 < argc) {
            opt_align = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--after") && i + 1 < argc) {
            const char *mode = argv[++i];
            if (!strcmp(mode, "cc"))
                after = AFTER_CC;
            else if (!strcmp(mode, "noaccess"))
                after = AFTER_NOACCESS;
            else if (!strcmp(mode, "reuse"))
                after = AFTER_REUSE;
            else
                usage();
        } else if (!strcmp(argv[i], "--root-ca") && i + 1 < argc) {
            root_ca_path = argv[++i];
        } else if (!strcmp(argv[i], "--quiet")) {
            opt_quiet = 1;
        } else {
            usage();
        }
    }
    if (i >= argc)
        usage();
    obj_path = argv[i++];
    if (opt_align < 1)
        usage();
    if (root_ca_path && !make_root_engine(root_ca_path))
        return 2;

    for (; i < argc; i++) {
        const char *cmd = argv[i];
        if (!strcmp(cmd, "run") || !strcmp(cmd, "status") || !strcmp(cmd, "stop") ||
            !strcmp(cmd, "selftest") || !strcmp(cmd, "usage")) {
            static const struct { const char *name; int cmd; } table[] = {
                { "run", 1 }, { "stop", 2 }, { "status", 3 }, { "selftest", 4 }, { "usage", 5 }
            };
            int k, code = 0;
            const char *text = "";
            for (k = 0; k < (int)(sizeof table / sizeof table[0]); k++)
                if (!strcmp(table[k].name, cmd))
                    code = table[k].cmd;
            if (!strcmp(cmd, "run")) {
                if (i + 1 >= argc)
                    usage();
                text = argv[++i];
            } else if (!strcmp(cmd, "status") && i + 1 < argc && !strcmp(argv[i + 1], "log")) {
                text = argv[++i];
            }
            call_packed(code, text);
        } else if (!strcmp(cmd, "raw")) {
            uint8_t buf[8192];
            size_t n;
            if (i + 2 >= argc)
                usage();
            n = make_raw(argv[i + 2], buf, sizeof buf);
            call_go(argv[i + 1], buf, n);
            i += 2;
        } else if (!strcmp(cmd, "rawn")) {
            if (i + 2 >= argc)
                usage();
            call_raw_nonul(argv[i + 1], argv[i + 2]);
            i += 2;
        } else if (!strcmp(cmd, "waitfile")) {
            /* lets the test runner keep the engine running until it is done with it */
            int tries;
            if (i + 1 >= argc)
                usage();
            for (tries = 0; tries < 3000; tries++) {
                if (GetFileAttributesA(argv[i + 1]) != INVALID_FILE_ATTRIBUTES)
                    break;
                Sleep(20);
            }
            i++;
        } else if (!strcmp(cmd, "vmstat")) {
            SIZE_T total = 0;
            uint8_t *a = NULL;
            MEMORY_BASIC_INFORMATION mbi;
            while (VirtualQuery(a, &mbi, sizeof mbi) == sizeof mbi) {
                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE)
                    total += mbi.RegionSize - retained_in(a, mbi.RegionSize);
                a += mbi.RegionSize;
            }
            printf("VM %llu\n", (unsigned long long)total);
            fflush(stdout);
        } else if (!strcmp(cmd, "vmx")) {
            /* private regions that still carry execute access: the engine's private
               copy must be among them while it runs and must be gone once stopped */
            uint8_t *a = NULL;
            unsigned n = 0;
            SIZE_T total = 0;
            MEMORY_BASIC_INFORMATION mbi;
            while (VirtualQuery(a, &mbi, sizeof mbi) == sizeof mbi) {
                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                    (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
                    retained_in(a, mbi.RegionSize) < mbi.RegionSize) {
                    printf("VMX %p %llu %08lX\n", a, (unsigned long long)mbi.RegionSize, (unsigned long)mbi.Protect);
                    n++;
                    total += mbi.RegionSize;
                }
                a += mbi.RegionSize;
            }
            printf("VMX %u regions, %llu bytes\n", n, (unsigned long long)total);
            fflush(stdout);
        } else if (!strcmp(cmd, "vmr")) {
            /* every private committed region (the retained images left out), sorted by
               size then address: to see what a difference between two vmstat lines is */
            struct { SIZE_T bytes; DWORD protect; } rows[4096];
            unsigned n = 0, k, j;
            SIZE_T total = 0;
            uint8_t *a = NULL;
            MEMORY_BASIC_INFORMATION mbi;
            while (VirtualQuery(a, &mbi, sizeof mbi) == sizeof mbi && n < sizeof rows / sizeof rows[0]) {
                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE) {
                    SIZE_T bytes = mbi.RegionSize - retained_in(a, mbi.RegionSize);
                    if (bytes) {
                        rows[n].bytes = bytes;
                        rows[n].protect = mbi.Protect;
                        n++;
                        total += bytes;
                    }
                }
                a += mbi.RegionSize;
            }
            for (k = 1; k < n; k++) {
                SIZE_T b = rows[k].bytes;
                DWORD p = rows[k].protect;
                for (j = k; j > 0 && (rows[j - 1].bytes > b || (rows[j - 1].bytes == b && rows[j - 1].protect > p)); j--) {
                    rows[j] = rows[j - 1];
                }
                rows[j].bytes = b;
                rows[j].protect = p;
            }
            for (k = 0; k < n; k++)
                printf("VMR %llu %08lX\n", (unsigned long long)rows[k].bytes, (unsigned long)rows[k].protect);
            printf("VMR %u regions, %llu bytes\n", n, (unsigned long long)total);
            fflush(stdout);
        } else if (!strcmp(cmd, "sleep")) {
            if (i + 1 >= argc)
                usage();
            Sleep((DWORD)atoi(argv[++i]));
        } else if (!strcmp(cmd, "echo")) {
            if (i + 1 >= argc)
                usage();
            printf("%s\n", argv[++i]);
            fflush(stdout);
        } else {
            fprintf(stderr, "bofload: unknown command %s\n", cmd);
            usage();
        }
    }
    return 0;
}
