#!/usr/bin/env python3
"""
coff_layout.py -- finalises the wstunnel BOF and refuses to ship a broken one.

    python tools/coff_layout.py build/wt.linked.o dist/wstunnel.x64.o
    python tools/coff_layout.py --dump build/wt.linked.o

go() copies the loaded image into memory of its own and keeps running from
the copy (src/wt_persist.c). That needs three numbers the compiler cannot
know, so this tool writes them into the `g_layout` record after linking:

    anchor_rva   offset of wt_anchor from the start of the image
    text_size    bytes of code from the start of the image
    image_size   every section, laid out back to back

The only thing assumed about the loader is what every BOF already relies on:
the first section of the object is the code and it is mapped at offset 0.
Whatever a loader does after that (padding between sections, zeroing .bss)
is tolerated, and the audit checks that it really is.

The audit fails the build when:
  * an undefined symbol is anything but __imp_LIBRARY$Function or a Beacon
    API name, or names a function the DLL does not export on this machine;
  * the code section contains an absolute 64-bit address (the copy could not
    relocate it), or is not the only executable section;
  * a writable section starts inside the first page after the code (the copy
    protects that range read-and-execute);
  * g_layout is missing or writable, or wt_anchor is not inside the code.

Undefined symbols that nothing references are then dropped: GNU ld -r leaves
one behind (`__xl_f`) on some inputs and beacon would try to resolve it.
"""
import argparse
import ctypes
import struct
import sys
from pathlib import Path

MACHINE_AMD64 = 0x8664
SEC_CNT_CODE = 0x00000020
SEC_CNT_UNINITIALIZED_DATA = 0x00000080
SEC_MEM_EXECUTE = 0x20000000
SEC_MEM_WRITE = 0x80000000

SYM_EXTERNAL = 2
SYM_SECTION = 104

LAYOUT_MAGIC = 0x31544C57
PAGE = 0x1000
SECTION_PAD = 16
LAYOUT_SYMBOL = "g_layout"
ANCHOR_SYMBOL = "wt_anchor"
KNOWN_ENTRIES = ("go", "stop", "status", "selftest", "usage")
ALLOWED_LIBS = {"KERNEL32", "WS2_32", "SECUR32", "CRYPT32", "BCRYPT"}

RELOC_ABS64 = 0x1
RELOC_ABS32 = 0x2
# In code: relative to the instruction pointer or to the image, or the
# section half of such a pair. Elsewhere: addresses the copy's pointer scan
# looks after, and offsets that a move does not change.
RELOCS_OK_IN_CODE = {0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA}
RELOCS_OK_IN_DATA = {0x1, 0x3, 0xA, 0xB}
RELOC_NAMES = {
    0x0: "ABSOLUTE", 0x1: "ADDR64", 0x2: "ADDR32", 0x3: "ADDR32NB", 0x4: "REL32",
    0x5: "REL32_1", 0x6: "REL32_2", 0x7: "REL32_3", 0x8: "REL32_4", 0x9: "REL32_5",
    0xA: "SECTION", 0xB: "SECREL", 0xC: "SECREL7",
}


def reloc_name(t):
    return RELOC_NAMES.get(t, f"type {t:#x}")


class Section:
    def __init__(self, raw_name, fields, index):
        self.raw_name = raw_name              # the 8-byte field, reused verbatim on output
        (self.virtual_size, self.vma, self.raw_size, self.raw_ptr,
         self.reloc_ptr, _, self.n_relocs, _, self.characteristics) = fields
        self.name = None
        self.index = index                    # 1-based, as the symbol table counts them
        self.data = bytearray()
        self.relocs = []                      # (VirtualAddress, SymbolTableIndex, Type)

    def is_bss(self):
        return bool(self.characteristics & SEC_CNT_UNINITIALIZED_DATA) and self.raw_ptr == 0

    def is_code(self):
        return bool(self.characteristics & (SEC_CNT_CODE | SEC_MEM_EXECUTE))

    def is_writable(self):
        return bool(self.characteristics & SEC_MEM_WRITE) and not self.is_bss()


class Symbol:
    def __init__(self, raw, aux):
        self.raw = raw                        # 18 bytes
        self.aux = aux                        # raw 18-byte records that follow it
        name, self.value, self.section, self.type, self.storage, _ = struct.unpack("<8sIhHBB", raw)
        self.raw_name = name
        self.name = None
        self.index = 0


class Coff:
    def __init__(self, path):
        blob = Path(path).read_bytes()
        if len(blob) < 20 or blob[:2] != struct.pack("<H", MACHINE_AMD64):
            raise ValueError("not an x64 COFF object file")
        (_, n_sections, _, self.sym_ptr, self.n_symbols, opt_size, self.characteristics) = struct.unpack_from("<HHIIIHH", blob, 0)
        if opt_size != 0:
            raise ValueError("has an optional header: this is an image, not an object file")
        self.sections = []
        for i in range(n_sections):
            raw_name, *fields = struct.unpack_from("<8sIIIIIIHHI", blob, 20 + 40 * i)
            self.sections.append(Section(raw_name, fields, i + 1))
        self.symbols = []
        off = self.sym_ptr
        # SymbolTableIndex everywhere means the record number, and the
        # auxiliary records that follow a symbol count as records too.
        records = 0
        while records < self.n_symbols:
            naux = blob[off + 17]
            sym = Symbol(blob[off:off + 18], [blob[off + 18 + 18 * k: off + 36 + 18 * k] for k in range(naux)])
            sym.index = records
            self.symbols.append(sym)
            off += 18 * (1 + naux)
            records += 1 + naux
        self.strings = bytearray(blob[off:])
        if len(self.strings) < 4:
            raise ValueError("string table is missing")
        self._resolve_names(blob)

    def string(self, offset):
        end = self.strings.find(b"\0", offset)
        if offset < 4 or end < 0:
            raise ValueError(f"bad string table offset {offset}")
        return self.strings[offset:end].decode("ascii")

    def _resolve_names(self, blob):
        for s in self.sections:
            if s.raw_name.startswith(b"/"):
                s.name = self.string(int(s.raw_name.strip(b"\0")[1:]))
            else:
                s.name = s.raw_name.rstrip(b"\0").decode("ascii")
        for sym in self.symbols:
            if sym.raw_name[:4] == b"\0\0\0\0":
                sym.name = self.string(struct.unpack_from("<I", sym.raw_name, 4)[0])
            else:
                sym.name = sym.raw_name.rstrip(b"\0").decode("ascii")
        for s in self.sections:
            if not s.is_bss():
                s.data = bytearray(blob[s.raw_ptr:s.raw_ptr + s.raw_size])
                if len(s.data) != s.raw_size:
                    raise ValueError(f"section {s.name} is truncated")
            for k in range(s.n_relocs):
                s.relocs.append(struct.unpack_from("<IIH", blob, s.reloc_ptr + 10 * k))

    def find(self, name):
        for sym in self.symbols:
            if sym.name == name and sym.storage != SYM_SECTION:
                return sym
        return None

    def symbol_at(self, record):
        return next(s for s in self.symbols if s.index == record)

    def section_of(self, sym):
        return self.sections[sym.section - 1] if 0 < sym.section <= len(self.sections) else None

    def rva(self, section):
        """Where a loader that adds no padding puts a section."""
        return sum(s.raw_size for s in self.sections if s.index < section.index)

    def image_size(self):
        return sum(s.raw_size for s in self.sections)

    def drop_symbols(self, indexes):
        """Removes symbols and renumbers what is left. Raises if a relocation
        still needs one of them."""
        keep = [s for s in self.symbols if s.index not in indexes]
        remap, records = {}, 0
        for s in keep:
            remap[s.index] = records
            records += 1 + len(s.aux)
        for s in self.sections:
            s.relocs = [(addr, remap[target], typ) for addr, target, typ in s.relocs]
        self.n_symbols = records
        for sym in keep:
            sym.index = remap[sym.index]
        self.symbols = keep

    def name_field(self, name):
        """The 8-byte name field of a symbol record: inline when it fits,
        otherwise a reference into the string table."""
        raw = name.encode("ascii")
        if len(raw) <= 8:
            return raw.ljust(8, b"\0")
        if name not in self._strings_by_name:
            self._strings_by_name[name] = len(self.strings)
            self.strings.extend(raw + b"\0")
        return b"\0\0\0\0" + struct.pack("<I", self._strings_by_name[name])

    def to_bytes(self, timestamp=0):
        out = bytearray(20 + 40 * len(self.sections))
        data_at = {}
        for s in self.sections:
            data_at[s.index] = len(out) if not s.is_bss() else 0
            if not s.is_bss():
                out += s.data
            while len(out) % 4:
                out += b"\0"
        reloc_at = {}
        for s in self.sections:
            reloc_at[s.index] = len(out) if s.relocs else 0
            for addr, target, typ in s.relocs:
                out += struct.pack("<IIH", addr, target, typ)
        sym_at = len(out)
        # Section names stay where they were, so the original string table has to stay too
        self._strings_by_name = {}
        off = 4
        while off < len(self.strings) - 1:
            end = self.strings.find(b"\0", off)
            if end < 0:
                break
            self._strings_by_name.setdefault(self.strings[off:end].decode("ascii", "replace"), off)
            off = end + 1
        for sym in self.symbols:
            out += self.name_field(sym.name) + sym.raw[8:] + b"".join(sym.aux)
        struct.pack_into("<I", self.strings, 0, len(self.strings))
        out += self.strings

        struct.pack_into("<HHIIIHH", out, 0, MACHINE_AMD64, len(self.sections), timestamp, sym_at,
                         self.n_symbols, 0, self.characteristics)
        for s in self.sections:
            header = struct.pack("<8sIIIIIIHHI", s.raw_name, s.virtual_size, s.vma, s.raw_size, data_at[s.index],
                                 reloc_at[s.index], 0, len(s.relocs), 0, s.characteristics)
            out[20 + 40 * (s.index - 1): 60 + 40 * (s.index - 1)] = header
        return bytes(out)


def page_up(n):
    return (n + PAGE - 1) & ~(PAGE - 1)


def import_problem(name):
    """A symbol beacon has to resolve. __imp_LIBRARY$Function must exist as an
    export, because beacon resolves it with GetProcAddress."""
    if name.startswith("__imp_Beacon"):
        return None
    if "$" not in name or not name.startswith("__imp_"):
        return "beacon cannot resolve it (not LIBRARY$Function and not a Beacon API name)"
    lib, fn = name[len("__imp_"):].split("$", 1)
    if lib.upper() not in ALLOWED_LIBS:
        return f"{lib} is not a library this BOF is allowed to load"
    try:
        getattr(ctypes.WinDLL(lib + ".dll"), fn)
    except (OSError, AttributeError) as e:
        return f"{lib}!{fn} does not exist on this machine ({e})"
    return None


def audit(coff):
    problems, orphans = [], []
    bad = problems.append
    if not coff.sections:
        return ["the object has no sections"], []
    text = coff.sections[0]
    rx_end = page_up(text.raw_size + SECTION_PAD)

    if not text.is_code() or not text.characteristics & SEC_MEM_EXECUTE:
        bad("the first section is not executable code")
    if text.characteristics & SEC_MEM_WRITE:
        bad("the code section is writable")
    for s in coff.sections[1:]:
        if s.is_code():
            bad(f"{s.name} is executable but is not the first section")
        if s.raw_size and s.is_writable() and coff.rva(s) < rx_end:
            bad(f"writable section {s.name} starts at {coff.rva(s):#x}, inside the code's read-and-execute "
                f"range [0, {rx_end:#x}); initialised writable data has to follow the read-only data")

    referenced = set()
    by_record = {sym.index: sym for sym in coff.symbols}
    for s in coff.sections:
        if s.name.startswith(".rdata$.refptr"):
            bad(f"{s.name} is a COMDAT reference-pointer section that CS 4.13's loader rejects; "
                "compile BOF sources with -mcmodel=small")

    # wt_fill_imports is the one function allowed to name an import. It ends
    # where the next symbol in the code begins (or at the end of the code).
    fill = coff.find("wt_fill_imports")
    if not fill or fill.section != text.index:
        imports_start = imports_end = None
        bad("wt_fill_imports is missing, so the audit cannot tell which code references imports directly")
    else:
        imports_start = fill.value
        later = [sym.value for sym in coff.symbols
                 if sym.section == text.index and sym.storage != SYM_SECTION and sym.value > fill.value]
        imports_end = min(later) if later else text.raw_size
    for s in coff.sections:
        ok = RELOCS_OK_IN_CODE if s is text else RELOCS_OK_IN_DATA
        for addr, target, typ in s.relocs:
            referenced.add(target)
            if typ not in ok:
                bad(f"{s.name}+{addr:#x}: {reloc_name(typ)} would not survive being copied")
            if typ == RELOC_ABS64 and target not in by_record:
                bad(f"{s.name}+{addr:#x}: relocation points past the symbol table")
            if s is text and typ in range(0x4, 0xA) and by_record[target].name.startswith("__imp_") and \
                    not (imports_start is not None and imports_start <= addr < imports_end):
                # An instruction-relative reference to an import slot is right in
                # beacon's image and wrong, by the copy distance, in the private one.
                bad(f"{s.name}+{addr:#x}: references import {by_record[target].name} directly; call through "
                    "WI(...) from wt.h instead (only wt_fill_imports may do otherwise)")

    for sym in coff.symbols:
        if sym.section != 0 or sym.storage != SYM_EXTERNAL:
            continue
        problem = import_problem(sym.name)
        if problem:
            if sym.index in referenced:
                bad(f"{sym.name}: {problem}")
            else:
                orphans.append(sym.index)

    layout = coff.find(LAYOUT_SYMBOL)
    if not layout:
        bad(f"{LAYOUT_SYMBOL} is missing")
    else:
        home = coff.section_of(layout)
        if home is None or home.is_writable():
            bad(f"{LAYOUT_SYMBOL} must sit in read-only data, not {home.name if home else 'an undefined section'}")
        elif struct.unpack_from("<I", home.data, layout.value + 12)[0] != LAYOUT_MAGIC:
            bad(f"{LAYOUT_SYMBOL} has the wrong magic; is it still four uint32 fields?")

    anchor = coff.find(ANCHOR_SYMBOL)
    if not anchor or coff.section_of(anchor) is not text or anchor.value >= text.raw_size:
        bad(f"{ANCHOR_SYMBOL} must be a label inside the code section")
    for name in KNOWN_ENTRIES:
        sym = coff.find(name)
        if sym and (sym.storage != SYM_EXTERNAL or sym.section <= 0):
            bad(f"entry point {name}() is not a global function")
    if not coff.find("go"):
        bad("entry point go() is missing")
    return problems, orphans


def finalise(src, dst):
    coff = Coff(src)
    problems, orphans = audit(coff)
    for p in problems:
        print("  ERROR " + p)
    if problems:
        print("  the build is not usable; nothing written")
        return 1
    for i in orphans:
        print(f"  dropped {coff.symbol_at(i).name}: undefined, referenced by nothing")
    coff.drop_symbols(set(orphans))

    text = coff.sections[0]
    layout = coff.find(LAYOUT_SYMBOL)
    anchor = coff.find(ANCHOR_SYMBOL)
    image = coff.image_size()
    struct.pack_into("<III", coff.section_of(layout).data, layout.value, anchor.value, text.raw_size, image)
    Path(dst).write_bytes(coff.to_bytes())
    imports = sum(1 for s in coff.symbols if s.section == 0)
    print(f"wrote {dst}: {image:#x} ({image} bytes) image, {text.raw_size:#x} of it code, {imports} imports, "
          f"read-and-execute range ends at {page_up(text.raw_size + SECTION_PAD):#x}")
    return 0


def dump(path):
    coff = Coff(path)
    print(f"{path}: {len(coff.sections)} sections, {len(coff.symbols)} symbols, {len(coff.strings):#x} string bytes")
    for s in coff.sections:
        kind = "code" if s.is_code() else "bss" if s.is_bss() else "writable" if s.is_writable() else "data"
        print(f"  [{s.index}] {s.name:<36} {s.raw_size:#8x} {kind:<8} {len(s.relocs)} relocs")
    for sym in coff.symbols:
        if sym.storage == SYM_EXTERNAL:
            state = "undefined" if sym.section == 0 else f"{coff.sections[sym.section - 1].name}+{sym.value:#x}"
            print(f"  {sym.index:5d}  {state:<34} {sym.name}")
    problems, orphans = audit(coff)
    for p in problems:
        print("  WOULD FAIL: " + p)
    for i in orphans:
        print(f"  WOULD DROP: {coff.symbol_at(i).name}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", help="linked object file (ld -r output)")
    ap.add_argument("dest", nargs="?", help="final BOF")
    ap.add_argument("--dump", action="store_true", help="describe the object and audit it, write nothing")
    args = ap.parse_args()
    try:
        if args.dump:
            dump(args.source)
            return 0
        if not args.dest:
            ap.error("dest is required unless --dump is given")
        return finalise(args.source, args.dest)
    except (ValueError, struct.error, KeyError, IndexError) as e:
        print(f"  ERROR malformed object: {e!r}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
