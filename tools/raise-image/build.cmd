@echo off
rem Builds the images raising is tested on (docs/raising-images.md), x64,
rem each linked with /DEBUGTYPE:CV,FIXUP so its PDB carries the FIXUP
rem stream, into testdata\raise-image:
rem   image.dll, image-tnl.dll: image.cpp as a DLL (exports, a forwarder, an
rem     ordinal-only export, resources, TLS, C++ EH), linked by link.exe and
rem     by turbonop-link;
rem   fixup-tnl.exe: tools\fixup\fixup.cpp, linked by turbonop-link (link.exe's
rem     link of it is testdata\fixup\fixup-x64.exe).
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
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 >nul 2>&1 || exit /b 1
set WORK=%~dp0..\..\target\fixtures\raise-image
rem Fresh each time: the linker updates an existing PDB in place.
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
cl /nologo /c /O2 /MD /Gy /EHsc /Zi /guard:cf /Fdimage.pdb "%~dp0image.cpp" || exit /b 1
rc /nologo /fo image.res "%~dp0image.rc" || exit /b 1
set FLAGS=/nologo /DLL /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /OPT:REF /OPT:ICF /INCREMENTAL:NO /Brepro /guard:cf /DEF:"%~dp0image.def"
link %FLAGS% /PDB:image.pdb image.obj image.res user32.lib /OUT:image.dll >nul || exit /b 1
"%TNL%" %FLAGS% /PDB:image-tnl.pdb image.obj image.res user32.lib /OUT:image-tnl.dll >nul || exit /b 1
cl /nologo /c /O2 /MD /Gy /EHsc /Zi /guard:cf /guard:ehcont /Fdfixup.pdb "%~dp0..\fixup\fixup.cpp" || exit /b 1
"%TNL%" /nologo /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /OPT:REF /OPT:ICF /INCREMENTAL:NO /Brepro /guard:cf /guard:ehcont /DELAYLOAD:user32.dll /PDB:fixup-tnl.pdb fixup.obj user32.lib delayimp.lib /OUT:fixup-tnl.exe >nul || exit /b 1
for %%f in (image.dll image.pdb image-tnl.dll image-tnl.pdb fixup-tnl.exe fixup-tnl.pdb) do copy /y %%f "%OUT%\%%f" >nul || exit /b 1
exit /b 0
