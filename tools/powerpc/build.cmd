@echo off
rem Writes turbonop-powerpc's tables (crates\isa\powerpc\src\generated\tables.rs)
rem from LLVM's TableGen records of its PowerPC target, and the decoder's
rem golden file (crates\isa\powerpc\tests\data\golden.txt) from llvm-objdump's
rem text for encodings of each instruction. LLVM_BIN names an LLVM bin
rem directory (llvm-tblgen, llvm-mc, llvm-objcopy, llvm-objdump); LLVM_SRC
rem its llvm source directory.
setlocal
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build 1>&2 & exit /b 1)
if "%LLVM_SRC%"=="" (echo set LLVM_SRC to an LLVM source tree's llvm directory 1>&2 & exit /b 1)
rem (Which LLVM made the tables: llvm-tblgen's version, and its source
rem tree's commit, in their headers.)
for /f "tokens=1-3" %%a in ('""%LLVM_BIN%\llvm-tblgen.exe" --version"') do if "%%a %%b"=="LLVM version" set LLVM_VERSION=%%c
for /f %%c in ('git -C "%LLVM_SRC%" rev-parse HEAD') do set LLVM_COMMIT=%%c
set TABLEGEN_LLVM=%LLVM_VERSION% (llvm-project %LLVM_COMMIT%)
set CRATE=%~dp0..\..\crates\isa\powerpc
"%LLVM_BIN%\llvm-tblgen.exe" --dump-json -I "%LLVM_SRC%\include" -I "%LLVM_SRC%\lib\Target\PowerPC" "%LLVM_SRC%\lib\Target\PowerPC\PPC.td" -o "%TEMP%\ppc.json" || exit /b 1
"%LLVM_BIN%\llvm-tblgen.exe" -gen-instr-info -I "%LLVM_SRC%\include" -I "%LLVM_SRC%\lib\Target\PowerPC" "%LLVM_SRC%\lib\Target\PowerPC\PPC.td" -o "%TEMP%\ppc.instrinfo.inc" || exit /b 1
python "%~dp0extract.py" "%TEMP%\ppc.json" "%CRATE%\src\generated\tables.rs" || exit /b 1
del "%TEMP%\ppc.json"
del "%TEMP%\ppc.instrinfo.inc"
python "%~dp0oracle.py" "%LLVM_BIN%" "%CRATE%" || exit /b 1
