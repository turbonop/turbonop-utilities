@echo off
rem Builds fixup.cpp with MSVC, linked by link.exe with
rem /DEBUGTYPE:CV,FIXUP, so each PDB carries the FIXUP stream:
rem testdata\fixup\fixup-x64.exe, fixup-arm64.exe, and fixup-x64-ltcg.exe
rem (/GL and /LTCG), each with its PDB. /guard:cf, /guard:ehcont, C++ EH,
rem SEH, TLS, and a delay-loaded import (user32.dll) put their tables in
rem the image. The C runtime is the DLL (/MD), to keep the PDBs small.
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\fixup
if not exist "%OUT%" mkdir "%OUT%"
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call :arch amd64 x64 "" "" || exit /b 1
call :arch amd64_arm64 arm64 "" "" || exit /b 1
call :arch amd64 x64-ltcg /GL /LTCG || exit /b 1
exit /b 0

:arch
setlocal
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" %1 >nul 2>&1 || exit /b 1
set WORK=%~dp0..\..\target\fixtures\fixup-%2
rem Fresh each time: the linker updates an existing PDB in place.
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
cl /nologo /c /O2 /MD /Gy /EHsc /Zi /guard:cf /guard:ehcont %~3 /Fdfixup.pdb "%~dp0fixup.cpp" || exit /b 1
link /nologo /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /OPT:REF /OPT:ICF /INCREMENTAL:NO /Brepro /guard:cf /guard:ehcont %~4 /DELAYLOAD:user32.dll /PDB:fixup-%2.pdb fixup.obj user32.lib delayimp.lib /OUT:fixup-%2.exe >nul || exit /b 1
for %%f in (exe pdb) do copy /y fixup-%2.%%f "%OUT%\fixup-%2.%%f" >nul || exit /b 1
exit /b 0
