@echo off
rem Builds the x86 (32-bit) images raising is tested on
rem (docs/raising-images.md), each linked with /DEBUGTYPE:CV,FIXUP so its
rem PDB carries the FIXUP stream, and /SAFESEH, into testdata\raise-image:
rem   image-x86.dll, image-x86-tnl.dll: image.cpp as a DLL (exports, a
rem     forwarder, an ordinal-only export, resources, TLS, C++ EH,
rem     /guard:cf), linked by link.exe and by turbonop-link;
rem   fixup-x86.exe, fixup-x86-tnl.exe: tools\fixup\fixup.cpp (C++ EH,
rem     SEH, a delay load, TLS, /guard:cf; x86 has no /guard:ehcont),
rem     /O2, linked by link.exe and by turbonop-link;
rem   fixup-x86-od.exe: the same, /Od (frames with EBP, _except_handler4's
rem     scope tables, /GS cookies), linked by link.exe;
rem   seh-x86.exe: tools\shuffle\seh.c, /O2 with the static CRT (switch
rem     tables in code with more code after them), linked by link.exe
rem     without a PDB: for tier C.
rem turbonop-link is built with cargo (CARGO_TARGET_DIR, if set, says where).
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\raise-image
if not exist "%OUT%" mkdir "%OUT%"
cargo build --release -q -p turbonop-link --manifest-path "%~dp0..\..\Cargo.toml" || exit /b 1
set TARGET=%CARGO_TARGET_DIR%
if "%TARGET%"=="" set TARGET=%~dp0..\..\target
set TNL=%TARGET%\release\turbonop-link.exe
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64_x86 >nul 2>&1 || exit /b 1
set WORK=%~dp0..\..\target\fixtures\raise-image-x86
rem Fresh each time: the linker updates an existing PDB in place.
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
cl /nologo /c /O2 /MD /Gy /EHsc /Zi /guard:cf /Fdimage.pdb "%~dp0image.cpp" || exit /b 1
rc /nologo /fo image.res "%~dp0image.rc" || exit /b 1
set FLAGS=/nologo /DLL /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /OPT:REF /OPT:ICF /INCREMENTAL:NO /Brepro /SAFESEH /guard:cf /DEF:"%~dp0image.def"
link %FLAGS% /PDB:image-x86.pdb image.obj image.res user32.lib /OUT:image-x86.dll >nul || exit /b 1
"%TNL%" %FLAGS% /PDB:image-x86-tnl.pdb image.obj image.res user32.lib /OUT:image-x86-tnl.dll >nul || exit /b 1
cl /nologo /c /O2 /MD /Gy /EHsc /Zi /guard:cf /Fdfixup.pdb "%~dp0..\fixup\fixup.cpp" || exit /b 1
set FLAGS=/nologo /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /OPT:REF /OPT:ICF /INCREMENTAL:NO /Brepro /SAFESEH /guard:cf /DELAYLOAD:user32.dll
link %FLAGS% /PDB:fixup-x86.pdb fixup.obj user32.lib delayimp.lib /OUT:fixup-x86.exe >nul || exit /b 1
"%TNL%" %FLAGS% /PDB:fixup-x86-tnl.pdb fixup.obj user32.lib delayimp.lib /OUT:fixup-x86-tnl.exe >nul || exit /b 1
mkdir od
cl /nologo /c /Od /MD /Gy /EHsc /Zi /guard:cf /Fdod\fixup.pdb /Food\fixup.obj "%~dp0..\fixup\fixup.cpp" || exit /b 1
link %FLAGS% /PDB:fixup-x86-od.pdb od\fixup.obj user32.lib delayimp.lib /OUT:fixup-x86-od.exe >nul || exit /b 1
mkdir seh
cl /nologo /c /O2 /MT /GS- /EHsc /Brepro /Foseh\seh.obj "%~dp0..\shuffle\seh.c" || exit /b 1
link /nologo /INCREMENTAL:NO /Brepro /OPT:REF /OPT:NOICF /SAFESEH seh\seh.obj /OUT:seh-x86.exe >nul || exit /b 1
for %%f in (image-x86.dll image-x86.pdb image-x86-tnl.dll image-x86-tnl.pdb fixup-x86.exe fixup-x86.pdb fixup-x86-tnl.exe fixup-x86-tnl.pdb fixup-x86-od.exe fixup-x86-od.pdb seh-x86.exe) do copy /y %%f "%OUT%\%%f" >nul || exit /b 1
exit /b 0
