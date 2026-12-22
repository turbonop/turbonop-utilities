@echo off
rem Builds the type layout tests' Rust enums (enums.rs) into testdata\rust:
rem with DWARF, a Linux image, a WebAssembly module, and a Mach-O object
rem (Mach-O images leave their DWARF in their objects); a Windows DLL and
rem its PDB; and for each, the
rem layouts rustc says it chose (-Zprint-type-sizes, which needs unstable
rem options). Needs rustc, with the standard library for the four targets
rem (rustup target add), and the rust-lld it comes with.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\rust
set WORK=%~dp0..\..\target\fixtures\rust-enums
if not exist "%WORK%" mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
for /f "delims=" %%s in ('rustc --print sysroot') do set "SYSROOT=%%s"
for /f "tokens=2" %%h in ('rustc -vV ^| findstr /b host:') do set "LLD=%SYSROOT%\lib\rustlib\%%h\bin\rust-lld.exe"
call :compile enums-x86_64-linux x86_64-unknown-linux-musl || exit /b 1
"%LLD%" -flavor gnu -static --build-id=sha1 -e SAMPLE --unresolved-symbols=ignore-all enums-x86_64-linux.o -o "%OUT%\enums-x86_64-linux" || exit /b 1
call :compile enums-wasm wasm32-wasip1 || exit /b 1
"%LLD%" -flavor wasm --no-entry --allow-undefined --export=SAMPLE enums-wasm.o -o "%OUT%\enums-wasm.wasm" || exit /b 1
call :compile enums-arm64-macos aarch64-apple-darwin || exit /b 1
copy /y enums-arm64-macos.o "%OUT%" >nul || exit /b 1
call :compile enums-x86_64-windows x86_64-pc-windows-msvc || exit /b 1
rem (Copied here: a PDB names its linker, by its path.)
copy /y "%LLD%" . >nul || exit /b 1
.\rust-lld.exe -flavor link -dll -noentry -nodefaultlib -force:unresolved -brepro -debug -pdbaltpath:enums-x86_64-windows.pdb -export:SAMPLE,DATA -export:poll enums-x86_64-windows.o -out:enums-x86_64-windows.dll || exit /b 1
copy /y enums-x86_64-windows.dll "%OUT%" >nul || exit /b 1
copy /y enums-x86_64-windows.pdb "%OUT%" >nul || exit /b 1
exit /b 0

:compile
set RUSTC_BOOTSTRAP=1
rustc --edition 2024 --target %2 -Zprint-type-sizes -C opt-level=1 -C debuginfo=2 -C panic=abort -C codegen-units=1 "--remap-path-prefix=%SYSROOT%=/rustc" "--remap-path-prefix=%~dp0=" "--remap-path-prefix=%WORK%=." --emit obj -o %1.o "%~dp0enums.rs" > "%OUT%\%1.sizes.txt" || exit /b 1
set RUSTC_BOOTSTRAP=
exit /b 0
