@echo off
rem Builds testdata\wasm\exports: library.wasm, and importer.wasm, which
rem imports one of its exports, from tools\wasm\exports.c; and
rem library-unnamed.wasm, library.wasm without its functions' names. LLVM_BIN
rem names an LLVM bin directory.
setlocal
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build or release 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\wasm\exports
if not exist "%OUT%" mkdir "%OUT%"
cd /d "%OUT%" || exit /b 1
set CF=--target=wasm32 -O1 -nostdlib -fno-ident -Wl,--no-entry
"%LLVM_BIN%\clang.exe" %CF% -DLIBRARY "%~dp0exports.c" -o library.wasm || exit /b 1
"%LLVM_BIN%\clang.exe" %CF% -DLIBRARY -Wl,--strip-all "%~dp0exports.c" -o library-unnamed.wasm || exit /b 1
"%LLVM_BIN%\clang.exe" %CF% "%~dp0exports.c" -o importer.wasm || exit /b 1
exit /b 0
