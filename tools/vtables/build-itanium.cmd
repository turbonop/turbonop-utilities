@echo off
rem Builds itanium.cpp (and runtime.cpp) with clang and lld, with type
rem information and without debug information, into testdata\vtables:
rem   itanium.elf         ELF, x86-64, position-independent
rem   itanium-fixed.elf   ELF, x86-64, linked at its address (no relocations)
rem   itanium.macho       Mach-O, arm64
rem   itanium.wasm        WebAssembly
rem Their symbols are kept: the tests strip them. LLVM_BIN names LLVM's bin
rem directory. (Nothing here records a path.)
setlocal
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build or release 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\vtables
set WORK=%~dp0..\..\target\fixtures\vtables-itanium
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
set CFLAGS=-O1 -std=c++17 -ffreestanding -fno-exceptions -fno-stack-protector -fno-ident
call :compile x86_64-linux-gnu elf.o "-fPIE" || exit /b 1
call :compile x86_64-linux-gnu fixed.o "-fno-pic" || exit /b 1
call :compile arm64-apple-macos13 macho.o "" || exit /b 1
call :compile wasm32 wasm.o "" || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -pie --no-dynamic-linker -e start itanium.elf.o runtime.elf.o -o itanium.elf || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -e start itanium.fixed.o runtime.fixed.o -o itanium-fixed.elf || exit /b 1
"%LLVM_BIN%\ld64.lld.exe" -arch arm64 -platform_version macos 13.0 13.0 -e _start itanium.macho.o runtime.macho.o -o itanium.macho || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --export=start --entry=start itanium.wasm.o runtime.wasm.o -o itanium.wasm || exit /b 1
for %%x in (itanium.elf itanium-fixed.elf itanium.macho itanium.wasm) do copy /y %%x "%OUT%" >nul || exit /b 1
exit /b 0

:compile
"%LLVM_BIN%\clang++.exe" --target=%1 %CFLAGS% %~3 -frtti -c "%~dp0itanium.cpp" -o itanium.%2 || exit /b 1
"%LLVM_BIN%\clang++.exe" --target=%1 %CFLAGS% %~3 -fno-rtti -c "%~dp0runtime.cpp" -o runtime.%2 || exit /b 1
exit /b 0
