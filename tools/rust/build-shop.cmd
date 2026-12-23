@echo off
rem Builds the Rust program of shop\ into testdata\rust, for the tests of
rem crates, generic functions, panics, and futures: a Windows program and its
rem PDB, a Linux program and a WebAssembly module with their DWARF, and a
rem macOS library (whose DWARF is left in its objects: it has none). Its
rem dependencies' sources are named as Cargo's registry has them. The core
rem library's debug information is left out (it is ten times the rest).
rem Needs what build-enums.cmd does, and rust-objcopy, which comes with rustc.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\rust
set WORK=%~dp0..\..\target\fixtures\rust-shop
set SRC=%~dp0shop
if not exist "%WORK%" mkdir "%WORK%"
for /f "delims=" %%s in ('rustc --print sysroot') do set "SYSROOT=%%s"
for /f "tokens=2" %%h in ('rustc -vV ^| findstr /b host:') do set "BIN=%SYSROOT%\lib\rustlib\%%h\bin"
set "LLD=%BIN%\rust-lld.exe"
call :compile linux x86_64-unknown-linux-musl || exit /b 1
"%LLD%" -flavor gnu -static --gc-sections --build-id=sha1 -e start --unresolved-symbols=ignore-all main.o %LIBS% -o "%OUT%\shop-x86_64-linux" || exit /b 1
call :compile wasm wasm32-wasip1 || exit /b 1
"%LLD%" -flavor wasm --no-demangle --no-entry --allow-undefined --export=start main.o %LIBS% -o "%OUT%\shop-wasm.wasm" || exit /b 1
call :compile macos aarch64-apple-darwin || exit /b 1
"%LLD%" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -dylib -dead_strip -exported_symbol _start -S -undefined dynamic_lookup -install_name shop main.o %LIBS% -o "%OUT%\shop-arm64-macos" || exit /b 1
call :compile windows x86_64-pc-windows-msvc || exit /b 1
rem (Copied here: a PDB names its linker, by its path.)
copy /y "%LLD%" . >nul || exit /b 1
.\rust-lld.exe -flavor link -entry:start -subsystem:console -nodefaultlib -force:unresolved -opt:ref -brepro -debug -pdbaltpath:shop-x86_64-windows.pdb main.o %LIBS% -out:shop-x86_64-windows.exe || exit /b 1
copy /y shop-x86_64-windows.exe "%OUT%" >nul || exit /b 1
copy /y shop-x86_64-windows.pdb "%OUT%" >nul || exit /b 1
exit /b 0

rem main.o and the libraries (LIBS) of target %2, in %1.
:compile
if not exist "%WORK%\%1\core" mkdir "%WORK%\%1\core"
cd /d "%WORK%\%1" || exit /b 1
call :library old_money money.rs money-0.1.4 %2 "--crate-name money -C metadata=old" || exit /b 1
call :library new_money money.rs money-0.2.0 %2 "--crate-name money -C metadata=new --cfg new" || exit /b 1
call :library sorting sorting.rs sorting-1.4.2 %2 "--crate-name sorting" || exit /b 1
rustc %FLAGS% --target %2 --crate-type rlib --crate-name pricing "--remap-path-prefix=%SRC%=/home/user/shop/pricing/src" --extern money=libnew_money.rlib --extern sorting=libsorting.rlib -o libpricing.rlib "%SRC%\pricing.rs" || exit /b 1
rustc %FLAGS% --target %2 --crate-type bin --crate-name shop "--remap-path-prefix=%SRC%=/home/user/shop/src" --extern old_money=libold_money.rlib --extern new_money=libnew_money.rlib --extern sorting=libsorting.rlib --extern pricing=libpricing.rlib -L . --emit obj -o main.o "%SRC%\main.rs" || exit /b 1
rem (Mach-O's as it is: -S leaves its debug information out, and the linker
rem needs what rust-objcopy drops to strip dead code.)
for %%l in ("%SYSROOT%\lib\rustlib\%2\lib\libcore-*.rlib") do (
  if "%1"=="macos" (copy /y "%%l" core\libcore.rlib >nul || exit /b 1) else ("%BIN%\rust-objcopy.exe" --strip-debug "%%l" core\libcore.rlib || exit /b 1)
)
set LIBS=libpricing.rlib libold_money.rlib libnew_money.rlib libsorting.rlib core\libcore.rlib
exit /b 0

:library
set FLAGS=--edition 2024 -C opt-level=1 -C debuginfo=2 -C panic=abort -C codegen-units=1 "--remap-path-prefix=%SYSROOT%\lib\rustlib\src\rust=/rustc/0ef1bc386059596dada8fb65b50425aab2ea637a" "--remap-path-prefix=%WORK%=."
rustc %FLAGS% --target %4 --crate-type rlib %~5 "--remap-path-prefix=%SRC%=/home/user/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/%3/src" -o lib%1.rlib "%SRC%\%2" || exit /b 1
exit /b 0
