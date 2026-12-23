@echo off
rem Builds the layout diff tests' structures (layouts.rs), and again as they
rem are in another build (--cfg v2: -v2), into testdata\layouts: with DWARF, a
rem Linux image, a WebAssembly module, and a Mach-O object (Mach-O images
rem leave their DWARF in their objects); and a Windows DLL and its PDB. Needs
rem rustc, with the standard library for the four targets (rustup target
rem add), and the rust-lld it comes with.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\layouts
set WORK=%~dp0..\..\target\fixtures\layouts
if not exist "%WORK%" mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
for /f "delims=" %%s in ('rustc --print sysroot') do set "SYSROOT=%%s"
for /f "tokens=2" %%h in ('rustc -vV ^| findstr /b host:') do set "LLD=%SYSROOT%\lib\rustlib\%%h\bin\rust-lld.exe"
rem (Copied here: a PDB names its linker, by its path.)
copy /y "%LLD%" . >nul || exit /b 1
call :build layouts "" || exit /b 1
call :build layouts-v2 "--cfg v2" || exit /b 1
exit /b 0

:build
call :compile %1-x86_64-linux x86_64-unknown-linux-musl %2 || exit /b 1
.\rust-lld.exe -flavor gnu -static --build-id=sha1 -e SAMPLE %1-x86_64-linux.o -o "%OUT%\%1-x86_64-linux" || exit /b 1
call :compile %1-wasm wasm32-wasip1 %2 || exit /b 1
.\rust-lld.exe -flavor wasm --no-entry --export=SAMPLE %1-wasm.o -o "%OUT%\%1-wasm.wasm" || exit /b 1
call :compile %1-arm64-macos aarch64-apple-darwin %2 || exit /b 1
copy /y %1-arm64-macos.o "%OUT%" >nul || exit /b 1
call :compile %1-x86_64-windows x86_64-pc-windows-msvc %2 || exit /b 1
.\rust-lld.exe -flavor link -dll -noentry -nodefaultlib -brepro -debug -pdbaltpath:%1-x86_64-windows.pdb -export:SAMPLE,DATA %1-x86_64-windows.o -out:%1-x86_64-windows.dll || exit /b 1
copy /y %1-x86_64-windows.dll "%OUT%" >nul || exit /b 1
copy /y %1-x86_64-windows.pdb "%OUT%" >nul || exit /b 1
exit /b 0

:compile
rustc --edition 2024 --target %2 %~3 --check-cfg cfg(v2) --crate-name layouts -C opt-level=1 -C debuginfo=2 -C panic=abort -C codegen-units=1 "--remap-path-prefix=%SYSROOT%=/rustc" "--remap-path-prefix=%~dp0=" "--remap-path-prefix=%WORK%=." --emit obj -o %1.o "%~dp0layouts.rs" || exit /b 1
exit /b 0
