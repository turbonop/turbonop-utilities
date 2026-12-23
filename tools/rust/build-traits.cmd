@echo off
rem Builds the trait objects of traits.rs into testdata\rust, for the tests
rem of vtables: with full debug information (which names each table), a
rem Linux and a WebAssembly program, and a Windows program with its PDB; and
rem with none, so that only the tables' contents tell what
rem they are, a Linux program and a macOS library. Needs what
rem build-enums.cmd does.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\rust
set WORK=%~dp0..\..\target\fixtures\rust-traits
if not exist "%WORK%" mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
for /f "delims=" %%s in ('rustc --print sysroot') do set "SYSROOT=%%s"
for /f "tokens=2" %%h in ('rustc -vV ^| findstr /b host:') do set "LLD=%SYSROOT%\lib\rustlib\%%h\bin\rust-lld.exe"
call :compile linux x86_64-unknown-linux-musl 2 || exit /b 1
"%LLD%" -flavor gnu -static --gc-sections --build-id=sha1 -e start --unresolved-symbols=ignore-all linux.o -o "%OUT%\traits-x86_64-linux" || exit /b 1
call :compile linux-bare x86_64-unknown-linux-musl 0 || exit /b 1
"%LLD%" -flavor gnu -pie --no-dynamic-linker --gc-sections --build-id=sha1 -e start --unresolved-symbols=ignore-all linux-bare.o -o "%OUT%\traits-bare-x86_64-linux" || exit /b 1
call :compile wasm wasm32-wasip1 2 || exit /b 1
"%LLD%" -flavor wasm --no-entry --allow-undefined --export=start wasm.o -o "%OUT%\traits-wasm.wasm" || exit /b 1
call :compile macos-bare aarch64-apple-darwin 0 || exit /b 1
"%LLD%" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -dylib -dead_strip -exported_symbol _start -undefined dynamic_lookup -install_name traits macos-bare.o -o "%OUT%\traits-bare-arm64-macos" || exit /b 1
call :compile windows x86_64-pc-windows-msvc 2 || exit /b 1
rem (Copied here: a PDB names its linker, by its path.)
copy /y "%LLD%" . >nul || exit /b 1
.\rust-lld.exe -flavor link -entry:start -subsystem:console -nodefaultlib -force:unresolved -opt:ref -brepro -debug -pdbaltpath:traits-x86_64-windows.pdb windows.o -out:traits-x86_64-windows.exe || exit /b 1
copy /y traits-x86_64-windows.exe "%OUT%" >nul || exit /b 1
copy /y traits-x86_64-windows.pdb "%OUT%" >nul || exit /b 1
exit /b 0

:compile
rustc --edition 2024 --target %2 --crate-name traits -C opt-level=1 -C debuginfo=%3 -C panic=abort -C codegen-units=1 "--remap-path-prefix=%SYSROOT%=/rustc" "--remap-path-prefix=%~dp0=" "--remap-path-prefix=%WORK%=." --emit obj -o %1.o "%~dp0traits.rs" || exit /b 1
exit /b 0
