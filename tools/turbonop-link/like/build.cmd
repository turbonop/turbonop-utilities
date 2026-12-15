@echo off
rem Builds the inputs of turbonop-link's like test into testdata\turbonop-link\like
rem (x64\in, x86\in, arm64\in: objects, import and static libraries, a .res) from the
rem sources here, and then the links its links.txt lists, as link.exe makes them
rem (links.py make). Needs Visual Studio with the three machines' compilers,
rem its link.exe the version turbonop-link follows (14.52).
setlocal
rem (Run from R:, the repository mapped: see ..\..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\..\neutral.cmd" "%~f0" & exit /b)
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call :machine x64 amd64 || exit /b 1
call :machine x86 amd64_x86 || exit /b 1
call :machine arm64 amd64_arm64 || exit /b 1
exit /b 0

:machine
setlocal
set SRC=%~dp0
set OUT=%~dp0..\..\..\testdata\turbonop-link\like
set WORK=%~dp0..\..\..\target\fixtures\turbonop-link-like\%1
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" %2 >nul 2>&1 || exit /b 1
if exist "%WORK%" rd /s /q "%WORK%"
mkdir "%WORK%" || exit /b 1
if not exist "%OUT%\%1\in" mkdir "%OUT%\%1\in" || exit /b 1
cd /d "%WORK%" || exit /b 1
for %%f in (main more exported late library1 library2 library3) do cl /nologo /c /std:c++17 /O1 /Gy /Z7 /GS- /GR- /Zl /guard:cf /Brepro "%SRC%%%f.cpp" || exit /b 1
cl /nologo /c /O1 /Z7 /GS- /Zl /guard:cf /Brepro "%SRC%support.c" || exit /b 1
set MEMBERS=library1.obj library2.obj library3.obj
if "%1"=="x86" (
  ml /nologo /c /Brepro /safeseh /Fo tls.obj "%SRC%tls.asm" || exit /b 1
  call set MEMBERS=%%MEMBERS%% tls.obj
)
lib /nologo /Brepro /out:library.lib %MEMBERS% || exit /b 1
for %%f in (host late) do lib /nologo /Brepro /machine:%1 /def:"%SRC%%%f.def" /out:%%f.lib || exit /b 1
for %%f in (resources more) do rc /nologo /fo %%f.res "%SRC%%%f.rc" || exit /b 1
for %%f in (main.obj more.obj exported.obj late.obj support.obj library.lib host.lib late.lib resources.res more.res) do copy /y %%f "%OUT%\%1\in" >nul || exit /b 1
for %%f in (exports.def merged.def order.txt) do copy /y "%SRC%%%f" "%OUT%" >nul || exit /b 1
python -I "%SRC%links.py" make %1 || exit /b 1
exit /b 0
