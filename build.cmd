@echo off
rem Builds dist\wstunnel.x64.o, a Cobalt Strike Beacon Object File (x64 COFF).
rem
rem Needs an x86_64 MinGW-w64 toolchain (TDM-GCC 10 or later works) and Python 3.
rem   set CC=C:\TDM-GCC-64\bin\x86_64-w64-mingw32-gcc.exe   (default: x86_64-w64-mingw32-gcc on PATH)
rem   set PY=C:\Path\to\python.exe                          (default: python)
rem
rem   build.cmd          build the object file
rem   build.cmd exe      also build dist\wstunnel.exe, the foreground test client
rem   build.cmd test     also build the test loader and run test\run_tests.py
rem
rem No CRT, no libgcc: every libc routine is in src\wt_libc.c and every Win32 call is a
rem LIBRARY$Function import that beacon resolves at load time.
setlocal
cd /d "%~dp0"
if not defined CC set CC=x86_64-w64-mingw32-gcc
if not defined PY set PY=python

if not exist build mkdir build
if not exist dist mkdir dist
del /q build\wt_*.o 2>nul

rem Small model avoids COMDAT .rdata$.refptr.* sections rejected by CS 4.13 BOF loading.
set CFLAGS=-O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -mcmodel=small -fno-jump-tables -fno-reorder-functions -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -Iinclude
for %%f in (src\*.c) do (
    "%CC%" %CFLAGS% -c %%f -o build\%%~nf.o
    if errorlevel 1 exit /b 1
)
set OBJS=
for %%f in (build\wt_*.o) do call set OBJS=%%OBJS%% %%f
"%CC%" -nostdlib -r -o build\wstunnel.linked.o %OBJS%
if errorlevel 1 exit /b 1
"%PY%" tools\coff_layout.py build\wstunnel.linked.o dist\wstunnel.x64.o
if errorlevel 1 exit /b 1
rem the loader script reads the object from next to itself: cna\ is the folder to hand out
copy /y dist\wstunnel.x64.o cna\wstunnel.x64.o >nul
if errorlevel 1 exit /b 1

if "%~1"=="exe" (
    rem Console diagnosis uses the same engine, but no Beacon or relocated-image entry points.
    "%CC%" -O2 -Wall -Wextra -Wno-unused-parameter -Iinclude -o dist\wstunnel.exe tools\wstunnel_exe.c src\wt_args.c src\wt_buf.c src\wt_crypto.c src\wt_engine.c src\wt_json.c src\wt_jwt.c src\wt_libc.c src\wt_persist.c src\wt_socks5.c src\wt_tls.c src\wt_ws.c -lws2_32 -lbcrypt -lsecur32 -lcrypt32
    exit /b %errorlevel%
)

if not "%~1"=="test" exit /b 0
"%CC%" -O2 -Wall -o build\bofload.exe tools\bofload.c -lcrypt32
if errorlevel 1 exit /b 1
"%PY%" test\run_tests.py %2 %3 %4 %5 %6 %7 %8
exit /b %errorlevel%
