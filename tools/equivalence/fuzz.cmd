@echo off
rem Runs turbonop-equivalence's fuzzer (apps\turbonop-equivalence) in the
rem MSVC x64 environment, which it needs for cl.exe, lib.exe and link.exe:
rem
rem   tools\equivalence\fuzz.cmd [--seed N] [--sequences N] [--steps N] [--units N]
rem       [--library-units N^|FRACTION] [--library-update rebuild^|replace]
rem       [--librarian PATH]
rem       [--work DIR] [--linker PATH] [--incremental-linker PATH]
rem       [--omissions none^|link.exe] [--jobs N]
rem
rem Built in release (the comparisons are the slow part), into
rem CARGO_TARGET_DIR if it's set.
setlocal
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 >nul 2>&1 || exit /b 1
cd /d "%~dp0..\.." || exit /b 1
cargo run -q --release -p turbonop-equivalence -- fuzz %*
