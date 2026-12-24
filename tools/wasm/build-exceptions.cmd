@echo off
rem Builds testdata\wasm\exceptions: tools\wasm\exceptions.cpp with DWARF, in
rem both encodings of WebAssembly's exception handling: try-table.wasm
rem (try_table, as standardized), and legacy.wasm (try and catch, as before).
rem LLVM_BIN names an LLVM bin directory.
setlocal
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build or release 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\wasm\exceptions
if not exist "%OUT%" mkdir "%OUT%"
cd /d "%OUT%" || exit /b 1
set CF=--target=wasm32 -g -O1 -std=c++17 -ffreestanding -fno-ident -fwasm-exceptions -fdebug-compilation-dir=. -ffile-prefix-map=%~dp0=
"%LLVM_BIN%\clang++.exe" %CF% -mllvm -wasm-use-legacy-eh=false -c "%~dp0exceptions.cpp" -o try-table.o || exit /b 1
"%LLVM_BIN%\clang++.exe" %CF% -mllvm -wasm-use-legacy-eh=true -c "%~dp0exceptions.cpp" -o legacy.o || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --no-entry --allow-undefined try-table.o -o try-table.wasm || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --no-entry --allow-undefined legacy.o -o legacy.wasm || exit /b 1
del try-table.o legacy.o
exit /b 0
