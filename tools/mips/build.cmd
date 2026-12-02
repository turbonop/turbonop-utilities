@echo off
rem Writes turbonop-mips's tables (crates\isa\mips\src\generated\tables.rs, and
rem generated\micromips.rs, microMIPS's) from LLVM's TableGen records of its MIPS
rem target, and the decoder's golden files (crates\isa\mips\tests\data\golden.txt
rem and golden-micromips.txt) from llvm-objdump's text for encodings of
rem each instruction. LLVM_BIN names an LLVM bin directory
rem (llvm-tblgen, llvm-mc, llvm-objcopy, llvm-objdump); LLVM_SRC its llvm
rem source directory.
setlocal
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build 1>&2 & exit /b 1)
if "%LLVM_SRC%"=="" (echo set LLVM_SRC to an LLVM source tree's llvm directory 1>&2 & exit /b 1)
rem (Which LLVM made the tables: llvm-tblgen's version, and its source
rem tree's commit, in their headers.)
for /f "tokens=1-3" %%a in ('""%LLVM_BIN%\llvm-tblgen.exe" --version"') do if "%%a %%b"=="LLVM version" set LLVM_VERSION=%%c
for /f %%c in ('git -C "%LLVM_SRC%" rev-parse HEAD') do set LLVM_COMMIT=%%c
set TABLEGEN_LLVM=%LLVM_VERSION% (llvm-project %LLVM_COMMIT%)
set CRATE=%~dp0..\..\crates\isa\mips
"%LLVM_BIN%\llvm-tblgen.exe" --dump-json -I "%LLVM_SRC%\include" -I "%LLVM_SRC%\lib\Target\Mips" "%LLVM_SRC%\lib\Target\Mips\Mips.td" -o "%TEMP%\mips.json" || exit /b 1
"%LLVM_BIN%\llvm-tblgen.exe" -gen-instr-info -I "%LLVM_SRC%\include" -I "%LLVM_SRC%\lib\Target\Mips" "%LLVM_SRC%\lib\Target\Mips\Mips.td" -o "%TEMP%\mips.instrinfo.inc" || exit /b 1
python "%~dp0extract.py" "%TEMP%\mips.json" "%CRATE%\src\generated\tables.rs" "%CRATE%\src\generated\micromips.rs" || exit /b 1
del "%TEMP%\mips.json"
del "%TEMP%\mips.instrinfo.inc"
python "%~dp0oracle.py" "%LLVM_BIN%" "%CRATE%" || exit /b 1
