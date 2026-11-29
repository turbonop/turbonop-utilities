@echo off
rem Writes turbonop-riscv's tables (crates\isa\riscv\src\generated\tables.rs) from
rem LLVM's TableGen records of its RISC-V target, and the decoder's golden
rem file (crates\isa\riscv\tests\data\golden.txt) from llvm-objdump's text for
rem encodings of each instruction. LLVM_BIN names an LLVM bin directory
rem (llvm-tblgen, llvm-mc, llvm-objdump); LLVM_SRC its llvm source
rem directory. The records' dump is large, and slow to make.
setlocal
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build 1>&2 & exit /b 1)
if "%LLVM_SRC%"=="" (echo set LLVM_SRC to an LLVM source tree's llvm directory 1>&2 & exit /b 1)
rem (Which LLVM made the tables: llvm-tblgen's version, and its source
rem tree's commit, in their headers.)
for /f "tokens=1-3" %%a in ('""%LLVM_BIN%\llvm-tblgen.exe" --version"') do if "%%a %%b"=="LLVM version" set LLVM_VERSION=%%c
for /f %%c in ('git -C "%LLVM_SRC%" rev-parse HEAD') do set LLVM_COMMIT=%%c
set TABLEGEN_LLVM=%LLVM_VERSION% (llvm-project %LLVM_COMMIT%)
set CRATE=%~dp0..\..\crates\isa\riscv
"%LLVM_BIN%\llvm-tblgen.exe" --dump-json -I "%LLVM_SRC%\include" -I "%LLVM_SRC%\lib\Target\RISCV" "%LLVM_SRC%\lib\Target\RISCV\RISCV.td" -o "%TEMP%\riscv.json" || exit /b 1
"%LLVM_BIN%\llvm-tblgen.exe" -gen-instr-info -I "%LLVM_SRC%\include" -I "%LLVM_SRC%\lib\Target\RISCV" "%LLVM_SRC%\lib\Target\RISCV\RISCV.td" -o "%TEMP%\riscv.instrinfo.inc" || exit /b 1
python "%~dp0extract.py" "%TEMP%\riscv.json" "%CRATE%\src\generated\tables.rs" || exit /b 1
del "%TEMP%\riscv.json"
del "%TEMP%\riscv.instrinfo.inc"
python "%~dp0oracle.py" "%LLVM_BIN%" "%CRATE%" || exit /b 1
