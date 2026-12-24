#!/usr/bin/env bash
# Builds dist/wstunnel.x64.o, a Cobalt Strike Beacon Object File (COFF, x64).
#
#   ./build.sh                    build the object file
#   ./build.sh exe                also build dist/wstunnel.exe, the foreground test client
#   ./build.sh test [fragment...]  also build the test loader and run test/run_tests.py
#                                 (fragments select the tests whose name contains one)
#
# Needs an x86_64 MinGW-w64 toolchain (TDM-GCC 10 or later works) and Python 3.
#   CC            compiler            (default x86_64-w64-mingw32-gcc)
#   PY            python interpreter  (default python)
#
# No CRT, no libgcc: every libc routine is in src/wt_libc.c and every Win32
# call is a LIBRARY$Function import that beacon resolves at load time.
set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-x86_64-w64-mingw32-gcc}"
PY="${PY:-python}"
# Small model avoids MinGW's COMDAT .rdata$.refptr.* sections, which Cobalt Strike
# 4.13's BOF loader does not execute reliably. Code stays within one small image.
CFLAGS=(-O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -mcmodel=small
        -fno-jump-tables -fno-reorder-functions -fno-stack-protector
        -fno-asynchronous-unwind-tables -fno-ident -Iinclude)
mkdir -p build dist

objs=()
for src in src/*.c; do
    obj="build/$(basename "${src%.c}").o"
    "$CC" "${CFLAGS[@]}" -c "$src" -o "$obj"
    objs+=("$obj")
done
"$CC" -nostdlib -r -o build/wstunnel.linked.o "${objs[@]}"
"$PY" tools/coff_layout.py build/wstunnel.linked.o dist/wstunnel.x64.o

# the loader script reads the object from next to itself: cna/ is the folder to hand out
cp dist/wstunnel.x64.o cna/wstunnel.x64.o

if [[ "${1:-}" == "exe" ]]; then
    # Console diagnosis uses the same engine, but no Beacon or relocated-image entry points.
    "$CC" -O2 -Wall -Wextra -Wno-unused-parameter -Iinclude \
        -o dist/wstunnel.exe tools/wstunnel_exe.c \
        src/wt_args.c src/wt_buf.c src/wt_crypto.c src/wt_engine.c src/wt_json.c \
        src/wt_jwt.c src/wt_libc.c src/wt_persist.c src/wt_socks5.c src/wt_tls.c src/wt_ws.c \
        -lws2_32 -lbcrypt -lsecur32 -lcrypt32
    exit 0
fi

if [[ "${1:-}" == "test" ]]; then
    # the beacon-style loader of test/run_tests.py (--root-ca needs crypt32)
    "$CC" -O2 -Wall -o build/bofload.exe tools/bofload.c -lcrypt32
    shift
    "$PY" test/run_tests.py "$@"
fi
