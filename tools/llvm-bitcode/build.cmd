@echo off
rem Builds the LLVM bitcode fixtures in testdata\llvm-bitcode from kinds.c,
rem shapes.cpp, layouts.cpp, enums.rs, embed.c, every.ll, rare.ll, and constructors.ll,
rem with clang and the LLVM tools in
rem %LLVM_BIN% (by default an LLVM build at
rem C:\jm\dev\llvm-project\build-release\bin), and writes the oracles'
rem outputs beside them with oracle.py: llvm-dis's IR (.ll),
rem llvm-bcanalyzer's dump (.dump.txt), and llvm-lto2's symbol table
rem (.symtab.txt). See testdata\llvm-bitcode\README.md.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
if not defined LLVM_BIN set "LLVM_BIN=C:\jm\dev\llvm-project\build-release\bin"
set "OUT=%~dp0..\..\testdata\llvm-bitcode"
if not exist "%OUT%" mkdir "%OUT%"
set "WORK=%~dp0..\..\target\fixtures\llvm-bitcode"
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
set "SRC=%~dp0"
set "CC=%LLVM_BIN%\clang.exe"
set "LINUX=--target=x86_64-unknown-linux-gnu"

rem Plain bitcode (clang -c -emit-llvm), at -O1 and -O0, with debug info.
"%CC%" %LINUX% -O1 -g -c -emit-llvm "%SRC%kinds.c" -o kinds.bc || exit /b 1
"%CC%" %LINUX% -O0 -g -c -emit-llvm "%SRC%shapes.cpp" -o shapes-linux.bc || exit /b 1
rem Windows: exceptions are funclets (catchswitch, catchpad, cleanuppad).
"%CC%" --target=x86_64-pc-windows-msvc -O1 -g -fexceptions -fcxx-exceptions -c -emit-llvm "%SRC%shapes.cpp" -o shapes-windows.bc || exit /b 1
rem Types in debug information, of C++ and Rust, and the objects those very
rem modules compile to: their DWARF says the same types. (rustc's LLVM is its
rem own, whose bitcode ours reads.)
"%CC%" %LINUX% -std=c++17 -O1 -g -c -emit-llvm "%SRC%layouts.cpp" -o layouts.bc || exit /b 1
"%LLVM_BIN%\llc.exe" -filetype=obj -O1 -relocation-model=pic layouts.bc -o layouts.o || exit /b 1
for /f "delims=" %%s in ('rustc --print sysroot') do set "SYSROOT=%%s"
rustc --crate-type=lib --edition=2024 --target=x86_64-unknown-linux-musl -Cpanic=abort -Cdebuginfo=2 -Copt-level=1 -Ccodegen-units=1 --remap-path-prefix "%SYSROOT%=/rust" --emit=llvm-bc=enums.bc "%SRC%enums.rs" || exit /b 1
"%LLVM_BIN%\llc.exe" -filetype=obj -O1 -relocation-model=pic enums.bc -o enums.o || exit /b 1
rem ThinLTO's object: a summary, a string table, and a symbol table.
"%CC%" %LINUX% -O2 -flto=thin -c "%SRC%kinds.c" -o kinds-thin.bc || exit /b 1
rem Every instruction, type, and constant clang doesn't make, assembled by
rem opt (with no passes), which writes a symbol table where llvm-as doesn't.
"%LLVM_BIN%\opt.exe" "%SRC%every.ll" -o every.bc || exit /b 1
rem What other targets' modules have.
"%LLVM_BIN%\opt.exe" "%SRC%rare.ll" -o rare.bc || exit /b 1
"%LLVM_BIN%\opt.exe" "%SRC%constructors.ll" -o constructors.bc || exit /b 1
rem Two modules linked into one with debug information, and so of two compile
rem units, as a ThinLTO object.
"%LLVM_BIN%\llvm-link.exe" kinds.bc shapes-linux.bc -o linked0.bc || exit /b 1
"%LLVM_BIN%\opt.exe" --thinlto-bc linked0.bc -o linked.bc || exit /b 1
rem Summaries: a profile's calls, and virtual calls by their types; and full
rem LTO's.
"%LLVM_BIN%\opt.exe" --thinlto-bc "%SRC%summary.ll" -o summary.bc || exit /b 1
"%CC%" %LINUX% -O2 -flto=thin -fwhole-program-vtables -fno-split-lto-unit -c "%SRC%vtables.cpp" -o vtables.bc || exit /b 1
"%CC%" %LINUX% -O2 -flto -c "%SRC%vtables.cpp" -o vtables-full.bc || exit /b 1
rem Darwin's LTO object: bitcode in its wrapper (0x0B17C0DE).
"%CC%" --target=x86_64-apple-macos11 -O1 -flto -c "%SRC%embed.c" -o embed-darwin.bc || exit /b 1
rem Bitcode embedded in each object format (-fembed-bitcode).
"%CC%" %LINUX% -O1 -fembed-bitcode -c "%SRC%embed.c" -o embed-elf.o || exit /b 1
"%CC%" --target=x86_64-apple-macos11 -O1 -fembed-bitcode -c "%SRC%embed.c" -o embed-macho.o || exit /b 1
rem (No time stamp in the COFF header: the same object each build.)
"%CC%" --target=x86_64-pc-windows-msvc -O1 -mno-incremental-linker-compatible -fembed-bitcode -c "%SRC%embed.c" -o embed-coff.obj || exit /b 1
"%CC%" --target=wasm32-unknown-unknown -O1 -fembed-bitcode -c "%SRC%embed.c" -o embed-wasm.o || exit /b 1
rem Two modules in one file, and an archive of bitcode members (and an
rem ELF object with bitcode in it).
"%LLVM_BIN%\llvm-cat.exe" -b kinds-thin.bc every.bc -o multi.bc || exit /b 1
"%LLVM_BIN%\llvm-ar.exe" --format=gnu rcsD libbitcode.a kinds-thin.bc every.bc embed-elf.o || exit /b 1
rem Other bitstreams: clang's serialized diagnostics (DIAG) and
rem optimization remarks (RMRK), with BLOCKINFO naming their blocks.
"%CC%" %LINUX% -Wall -fsyntax-only --serialize-diagnostics warn.dia "%SRC%warn.c" 2>nul
if not exist warn.dia exit /b 1
"%CC%" %LINUX% -O2 -c "%SRC%embed.c" -o remarks.o -fsave-optimization-record=bitstream -foptimization-record-file=embed.opt.bitstream || exit /b 1

for %%f in (kinds.bc shapes-linux.bc shapes-windows.bc layouts.bc layouts.o enums.bc enums.o kinds-thin.bc every.bc rare.bc constructors.bc linked.bc summary.bc vtables.bc vtables-full.bc embed-darwin.bc embed-elf.o embed-macho.o embed-coff.obj embed-wasm.o multi.bc libbitcode.a warn.dia embed.opt.bitstream) do copy /y %%f "%OUT%\%%f" >nul || exit /b 1
python "%SRC%oracle.py" "%LLVM_BIN%" "%OUT%" || exit /b 1
exit /b 0
