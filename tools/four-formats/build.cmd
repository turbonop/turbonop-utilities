@echo off
rem Builds one C++ program (shop.cpp, shapes.cpp) with clang and lld in
rem every format hexcavator reads, into testdata\four-formats:
rem   shop.exe (+ .pdb)   PE, x86-64, CodeView
rem   shop.elf            ELF, x86-64, DWARF 5
rem   shop.macho          Mach-O, arm64 (+ .dwarf, its debug information)
rem   shop.wasm           WebAssembly, DWARF 5
rem and shop-v2.* (-DV2), in which `refund` is new and `scratch` has grown,
rem to compare with; and with less debug information (ELF, DWARF 5):
rem   shop-lines.elf      its line tables, and functions inlined into others
rem                       (-gline-tables-only)
rem and waste.* (count.cpp, print.cpp: see waste.h), which has what findings
rem are of; its Mach-O image's debug information is in its objects, which
rem it names.
rem shop.elf.map.txt and shop.macho.map.txt are the linkers' maps: which object
rem each byte is from. LLVM_BIN names LLVM's bin directory.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build or release 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\four-formats
set WORK=%~dp0..\..\target\fixtures\four-formats
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
if not exist "%OUT%" mkdir "%OUT%"
cd /d "%WORK%" || exit /b 1
set CFLAGS=-O1 -g -std=c++17 -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector -fno-threadsafe-statics -fno-ident -ffile-prefix-map=%~dp0=
call :build shop "" || exit /b 1
call :build shop-v2 -DV2 || exit /b 1
call :less shop-lines -gline-tables-only || exit /b 1
call :waste || exit /b 1
exit /b 0

:build
for %%f in (shop shapes) do (
  "%LLVM_BIN%\clang++.exe" --target=x86_64-pc-windows-msvc %CFLAGS% -gcodeview -fdebug-compilation-dir=. %~2 -c "%~dp0%%f.cpp" -o %1-%%f.obj || exit /b 1
  "%LLVM_BIN%\clang++.exe" --target=x86_64-linux-gnu -gdwarf-5 -fPIE %CFLAGS% -fdebug-compilation-dir=. %~2 -c "%~dp0%%f.cpp" -o %1-%%f.elf.o || exit /b 1
  "%LLVM_BIN%\clang++.exe" --target=arm64-apple-macos13 %CFLAGS% -fdebug-compilation-dir=. %~2 -c "%~dp0%%f.cpp" -o %1-%%f.macho.o || exit /b 1
  "%LLVM_BIN%\clang++.exe" --target=wasm32 -gdwarf-5 %CFLAGS% -fdebug-compilation-dir=. %~2 -c "%~dp0%%f.cpp" -o %1-%%f.wasm.o || exit /b 1
)
"%LLVM_BIN%\lld-link.exe" /nologo /Brepro /debug /entry:start /subsystem:console /nodefaultlib /opt:noref /pdbaltpath:%%_PDB%% /map:%1.map /out:%1.exe /pdb:%1.pdb %1-shop.obj %1-shapes.obj || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -Map=%1.elf.map.txt -pie --no-dynamic-linker --build-id=sha1 -e start %1-shop.elf.o %1-shapes.elf.o -o %1.elf || exit /b 1
"%LLVM_BIN%\ld64.lld.exe" -map %1.macho.map.txt -arch arm64 -platform_version macos 13.0 13.0 -oso_prefix . -e _start %1-shop.macho.o %1-shapes.macho.o -o %1.macho || exit /b 1
"%LLVM_BIN%\dsymutil.exe" --flat --no-swiftmodule-timestamp --oso-prepend-path . %1.macho -o %1.macho.dwarf || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --export=start --entry=start %1-shop.wasm.o %1-shapes.wasm.o -o %1.wasm || exit /b 1
for %%x in (exe pdb elf macho macho.dwarf wasm) do copy /y %1.%%x "%OUT%" >nul || exit /b 1
if "%1"=="shop" for %%x in (elf macho) do copy /y %1.%%x.map.txt "%OUT%" >nul || exit /b 1
exit /b 0

:less
for %%f in (shop shapes) do (
  "%LLVM_BIN%\clang++.exe" --target=x86_64-linux-gnu -gdwarf-5 -fPIE %CFLAGS% -fdebug-compilation-dir=. %~2 -c "%~dp0%%f.cpp" -o %1-%%f.elf.o || exit /b 1
)
"%LLVM_BIN%\ld.lld.exe" -pie --no-dynamic-linker --build-id=sha1 -e start %1-shop.elf.o %1-shapes.elf.o -o %1.elf || exit /b 1
copy /y %1.elf "%OUT%" >nul || exit /b 1
exit /b 0

:waste
for %%f in (count print) do (
  "%LLVM_BIN%\clang++.exe" --target=x86_64-pc-windows-msvc %CFLAGS% -gcodeview -fdebug-compilation-dir=. -c "%~dp0%%f.cpp" -o waste-%%f.obj || exit /b 1
  "%LLVM_BIN%\clang++.exe" --target=x86_64-linux-gnu -gdwarf-5 -fPIE %CFLAGS% -fdebug-compilation-dir=. -c "%~dp0%%f.cpp" -o waste-%%f.elf.o || exit /b 1
  "%LLVM_BIN%\clang++.exe" --target=arm64-apple-macos13 %CFLAGS% -fdebug-compilation-dir=. -c "%~dp0%%f.cpp" -o waste-%%f.macho.o || exit /b 1
  "%LLVM_BIN%\clang++.exe" --target=wasm32 -gdwarf-5 %CFLAGS% -fdebug-compilation-dir=. -c "%~dp0%%f.cpp" -o waste-%%f.wasm.o || exit /b 1
)
"%LLVM_BIN%\lld-link.exe" /nologo /Brepro /debug /entry:start /subsystem:console /nodefaultlib /opt:noref /pdbaltpath:%%_PDB%% /out:waste.exe /pdb:waste.pdb waste-count.obj waste-print.obj || exit /b 1
"%LLVM_BIN%\ld.lld.exe" -pie --no-dynamic-linker --build-id=sha1 -e start waste-count.elf.o waste-print.elf.o -o waste.elf || exit /b 1
"%LLVM_BIN%\ld64.lld.exe" -arch arm64 -platform_version macos 13.0 13.0 -oso_prefix . -e _start waste-count.macho.o waste-print.macho.o -o waste.macho || exit /b 1
"%LLVM_BIN%\wasm-ld.exe" --export=start --entry=start waste-count.wasm.o waste-print.wasm.o -o waste.wasm || exit /b 1
for %%x in (waste.exe waste.pdb waste.elf waste.macho waste-count.macho.o waste-print.macho.o waste.wasm) do copy /y %%x "%OUT%" >nul || exit /b 1
exit /b 0
