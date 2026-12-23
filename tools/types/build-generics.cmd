@echo off
rem Builds the generic functions of generics.rs for the tests of hexcavator
rem types --templates, into testdata\generics: a Windows DLL and its PDB, a
rem Linux image (and -folded: its identical functions folded, --icf=all), a
rem macOS library (its DWARF in its object, beside it), and a WebAssembly
rem module. (Not optimized for size, nor more than -C opt-level=1: LLVM would
rem merge identical functions itself.) Needs rustc, with the standard library
rem for the four targets (rustup target add), and the rust-lld it comes with.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\generics
set WORK=%~dp0..\..\target\fixtures\generics
if not exist "%WORK%" mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
for /f "delims=" %%s in ('rustc --print sysroot') do set "SYSROOT=%%s"
for /f "tokens=2" %%h in ('rustc -vV ^| findstr /b host:') do set "LLD=%SYSROOT%\lib\rustlib\%%h\bin\rust-lld.exe"
rem (Copied here: a PDB names its linker, by its path.)
copy /y "%LLD%" . >nul || exit /b 1
call :compile generics-x86_64-linux x86_64-unknown-linux-musl || exit /b 1
.\rust-lld.exe -flavor gnu -shared --build-id=sha1 generics-x86_64-linux.o -o "%OUT%\generics-x86_64-linux" || exit /b 1
.\rust-lld.exe -flavor gnu -shared --icf=all --build-id=sha1 generics-x86_64-linux.o -o "%OUT%\generics-x86_64-linux-folded" || exit /b 1
call :compile generics-wasm wasm32-wasip1 || exit /b 1
.\rust-lld.exe -flavor wasm --no-entry --export=start generics-wasm.o -o "%OUT%\generics-wasm.wasm" || exit /b 1
call :compile generics-arm64-macos aarch64-apple-darwin || exit /b 1
.\rust-lld.exe -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -dylib -undefined dynamic_lookup -oso_prefix . -install_name generics generics-arm64-macos.o -o "%OUT%\generics-arm64-macos.dylib" || exit /b 1
copy /y generics-arm64-macos.o "%OUT%" >nul || exit /b 1
call :compile generics-x86_64-windows x86_64-pc-windows-msvc || exit /b 1
.\rust-lld.exe -flavor link -dll -noentry -nodefaultlib -opt:noicf -brepro -debug -pdbaltpath:generics-x86_64-windows.pdb -export:start generics-x86_64-windows.o -out:generics-x86_64-windows.dll || exit /b 1
copy /y generics-x86_64-windows.dll "%OUT%" >nul || exit /b 1
copy /y generics-x86_64-windows.pdb "%OUT%" >nul || exit /b 1
exit /b 0

:compile
rustc --edition 2024 --target %2 --crate-name generics -C opt-level=1 -C debuginfo=2 -C panic=abort -C codegen-units=1 "--remap-path-prefix=%SYSROOT%=/rustc" "--remap-path-prefix=%~dp0=" "--remap-path-prefix=%WORK%=." --emit obj -o %1.o "%~dp0generics.rs" || exit /b 1
exit /b 0
