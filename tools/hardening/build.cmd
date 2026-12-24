@echo off
rem Builds testdata\hardening: small images of each format built with
rem mitigations (guarded.*) and without (plain.*), stripped, so that what an
rem image shows of them is all there is to tell by. None has debug
rem information.
rem   guarded.so, plain.so        ELF, x86-64: canaries and a checked memcpy,
rem                               or neither; plain.so's stack and headers are
rem                               executable, and its RUNPATH relative
rem   guarded-static              ELF, x86-64: its canary routine its own
rem   guarded.dylib, plain.dylib  Mach-O, arm64: the same
rem   counted.dylib, uncounted.dylib  an Objective-C class with ARC, and not
rem   guarded.dll                 PE as MinGW's compilers make it: canaries of
rem                               libssp's
rem   guarded.wasm, plain.wasm    WebAssembly: canaries, and its stack before
rem                               its data; or neither
rem   unnamed.wasm                guarded.wasm without its names
rem   checked.wasm, unchecked.wasm  Rust, with overflow checks and without
rem LLVM_BIN names LLVM's bin directory; rustc has the wasm32-wasip1 target.
setlocal
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build or release 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\hardening
set WORK=%~dp0..\..\target\fixtures\hardening
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
if not exist "%OUT%" mkdir "%OUT%"
cd /d "%WORK%" || exit /b 1
set CF=-O1 -ffreestanding -fno-ident -fno-asynchronous-unwind-tables
set GUARDED=%CF% -fstack-protector-all -DCHECKED
set OWN=%CF% -fstack-protector-all -DOWN
set PLAIN=%CF% -fno-stack-protector -fno-builtin

set T=--target=x86_64-linux-gnu -fPIC
"%LLVM_BIN%\clang.exe" %T% %GUARDED% -c "%~dp0guarded.c" -o guarded.o || exit /b 1
"%LLVM_BIN%\clang.exe" %T% %PLAIN% -c "%~dp0guarded.c" -o plain.o || exit /b 1
"%LLVM_BIN%\clang.exe" %T% %OWN% -c "%~dp0guarded.c" -o own.o || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -shared -s -z now guarded.o -o "%OUT%\guarded.so" || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -shared -s -z execstack -z noseparate-code --no-rosegment -rpath lib plain.o -o "%OUT%\plain.so" || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -static -s -e copied own.o -o "%OUT%\guarded-static" || exit /b 1

set T=--target=arm64-apple-macos13
set DYLIB=-arch arm64 -platform_version macos 13.0 13.0 -dylib -undefined dynamic_lookup -x
"%LLVM_BIN%\clang.exe" %T% %GUARDED% -c "%~dp0guarded.c" -o guarded.macho.o || exit /b 1
"%LLVM_BIN%\clang.exe" %T% %PLAIN% -c "%~dp0guarded.c" -o plain.macho.o || exit /b 1
"%LLVM_BIN%\clang.exe" %T% %CF% -fobjc-arc -c "%~dp0counted.m" -o counted.o || exit /b 1
"%LLVM_BIN%\clang.exe" %T% %CF% -fno-objc-arc -c "%~dp0counted.m" -o uncounted.o || exit /b 1
"%LLVM_BIN%\ld64.lld.exe" %DYLIB% -install_name @rpath/guarded.dylib guarded.macho.o -o "%OUT%\guarded.dylib" || exit /b 1
"%LLVM_BIN%\ld64.lld.exe" %DYLIB% -install_name @rpath/plain.dylib -rpath lib plain.macho.o -o "%OUT%\plain.dylib" || exit /b 1
"%LLVM_BIN%\ld64.lld.exe" %DYLIB% -install_name @rpath/counted.dylib counted.o -o "%OUT%\counted.dylib" || exit /b 1
"%LLVM_BIN%\ld64.lld.exe" %DYLIB% -install_name @rpath/uncounted.dylib uncounted.o -o "%OUT%\uncounted.dylib" || exit /b 1

(echo LIBRARY libssp-0.dll& echo EXPORTS& echo __stack_chk_fail& echo __stack_chk_guard DATA& echo __memcpy_chk) > ssp.def
"%LLVM_BIN%\llvm-dlltool.exe" -m i386:x86-64 -d ssp.def -l libssp.a || exit /b 1
"%LLVM_BIN%\clang.exe" --target=x86_64-w64-windows-gnu %GUARDED% -c "%~dp0guarded.c" -o guarded.obj || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -m i386pep -shared -s -e copied --no-insert-timestamp --disable-runtime-pseudo-reloc guarded.obj libssp.a -o "%OUT%\guarded.dll" || exit /b 1

set T=--target=wasm32
"%LLVM_BIN%\clang.exe" %T% %OWN% -c "%~dp0guarded.c" -o own.wasm.o || exit /b 1
"%LLVM_BIN%\clang.exe" %T% %PLAIN% -mbulk-memory -c "%~dp0guarded.c" -o plain.wasm.o || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --no-entry --stack-first --export=copied own.wasm.o -o "%OUT%\guarded.wasm" || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --no-entry --stack-first --export=copied --strip-all own.wasm.o -o "%OUT%\unnamed.wasm" || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --no-entry --no-stack-first --export=copied --allow-undefined plain.wasm.o -o "%OUT%\plain.wasm" || exit /b 1

set RUST=rustc --edition 2024 --target wasm32-wasip1 --crate-type cdylib -O -C strip=symbols -C panic=abort -C opt-level=z
%RUST% -C overflow-checks=on "%~dp0overflow.rs" -o "%OUT%\checked.wasm" || exit /b 1
%RUST% -C overflow-checks=off "%~dp0overflow.rs" -o "%OUT%\unchecked.wasm" || exit /b 1
exit /b 0
