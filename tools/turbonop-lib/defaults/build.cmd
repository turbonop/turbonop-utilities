@echo off
rem Builds the COFF and Mach-O objects of turbonop-lib's defaults test into
rem testdata\turbonop-lib\defaults (coff\, macho\), from the sources here, and
rem then the archives archives.txt lists that lib.exe, llvm-lib, llvm-ar,
rem llvm-ranlib, and llvm-libtool-darwin make (archives.py make). The ELF
rem objects and GNU ar's archives are build.sh's (in Linux): run it first,
rem so llvm-ar's ELF archives are of its objects.
rem
rem   coff\a.obj b.obj c.obj   cl /O1 /Gy /Z7 /Brepro, x64
rem   coff\gl.obj              cl /GL
rem   coff\d.obj e.obj f.obj   clang-cl /O1 /Gy /Z7 /Brepro (e and f have
rem                            d's Box<int> too: its ??_E is a weak alias
rem                            in each)
rem   macho\{a,b,c}-{arm64,x86_64}.o   clang++ -O1 -g, macOS 13
rem
rem LLVM_BIN is where clang and LLVM's archivers are (the default is a
rem Release build of llvm-project at C:\jm\dev\llvm-project\build-release).
setlocal
rem (Run from R:, the repository mapped: see ..\..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\..\neutral.cmd" "%~f0" & exit /b)
if not defined LLVM_BIN set LLVM_BIN=C:\jm\dev\llvm-project\build-release\bin
set SRC=%~dp0
set OUT=%~dp0..\..\..\testdata\turbonop-lib\defaults
set WORK=%~dp0..\..\..\target\fixtures\turbonop-lib-defaults
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 >nul 2>&1 || exit /b 1
if exist "%WORK%" rd /s /q "%WORK%"
mkdir "%WORK%" || exit /b 1
if not exist "%OUT%\coff" mkdir "%OUT%\coff" || exit /b 1
if not exist "%OUT%\macho" mkdir "%OUT%\macho" || exit /b 1
cd /d "%WORK%" || exit /b 1
set CL_FLAGS=/nologo /c /std:c++17 /O1 /Gy /Z7 /GS- /GR- /Brepro
cl %CL_FLAGS% "%SRC%a.cpp" "%SRC%b.cpp" "%SRC%c.cpp" || exit /b 1
cl /nologo /c /O1 /GL /GS- /Brepro "%SRC%gl.cpp" || exit /b 1
"%LLVM_BIN%\clang-cl.exe" %CL_FLAGS% "%SRC%d.cpp" /Fo:d.obj || exit /b 1
for %%f in (e f) do "%LLVM_BIN%\clang-cl.exe" %CL_FLAGS% "%SRC%%%f.cpp" /Fo:%%f.obj || exit /b 1
for %%f in (a b c gl d e f) do copy /y %%f.obj "%OUT%\coff" >nul || exit /b 1
for %%a in (arm64 x86_64) do (
  for %%s in (a b c) do (
    "%LLVM_BIN%\clang++.exe" --target=%%a-apple-macos13 -std=c++17 -O1 -g -c "%SRC%%%s.cpp" -o "%OUT%\macho\%%s-%%a.o" || exit /b 1
  )
)
python "%SRC%archives.py" make --tools windows || exit /b 1
exit /b 0
