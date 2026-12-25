@echo off
rem Builds testdata\clr\Mixed.exe and its PDB (Mixed.cpp): a C++/CLI program,
rem native code and IL together, with MSVC (its C++/CLI support installed),
rem optimized. dumpbin's /disasm and /headers of it, and the PDB as DIA reads
rem it, are what the tests' numbers were checked against.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\clr
set WORK=%~dp0..\..\target\fixtures\clr-mixed
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%" || exit /b 1
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 >nul 2>&1 || exit /b 1
cd /d "%WORK%" || exit /b 1
cl /nologo /c /clr /Z7 /O2 /EHa /MD /Brepro "%~dp0Mixed.cpp" || exit /b 1
link /nologo /DEBUG /INCREMENTAL:NO /OPT:REF /OPT:ICF /Brepro /OUT:Mixed.exe Mixed.obj || exit /b 1
copy /y Mixed.exe "%OUT%" >nul || exit /b 1
copy /y Mixed.pdb "%OUT%" >nul || exit /b 1
exit /b 0
