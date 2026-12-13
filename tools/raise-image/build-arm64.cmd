@echo off
rem Builds the ARM64 images raising is tested on (docs/raising-images.md),
rem each linked with /DEBUGTYPE:CV,FIXUP so its PDB carries the FIXUP
rem stream, into testdata\raise-image:
rem   image-arm64.dll, image-arm64-tnl.dll: image.cpp as a DLL, linked by
rem     link.exe and by turbonop-link;
rem   fixup-arm64-tnl.exe: tools\fixup\fixup.cpp, linked by turbonop-link
rem     (link.exe's link of it is testdata\fixup\fixup-arm64.exe);
rem   thunk-arm64.exe, thunk-arm64-tnl.exe: thunk-near.s, thunk-filler.s,
rem     and thunk-far.s (by llvm-mc: LLVM_BIN names an LLVM bin directory),
rem     whose branches reach past 32 KB of code, linked by link.exe and by
rem     turbonop-link: the /DEBUG link's room after each piece of code,
rem     and range-extension thunks in it.
rem turbonop-link is built with cargo (CARGO_TARGET_DIR, if set, says where).
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
if "%LLVM_BIN%"=="" (echo set LLVM_BIN to the bin directory of an LLVM build or release 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\raise-image
if not exist "%OUT%" mkdir "%OUT%"
cargo build --release -q -p turbonop-link --manifest-path "%~dp0..\..\Cargo.toml" || exit /b 1
set TARGET=%CARGO_TARGET_DIR%
if "%TARGET%"=="" set TARGET=%~dp0..\..\target
set TNL=%TARGET%\release\turbonop-link.exe
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64_arm64 >nul 2>&1 || exit /b 1
set WORK=%~dp0..\..\target\fixtures\raise-image-arm64
rem Fresh each time: the linker updates an existing PDB in place.
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%"
cd /d "%WORK%" || exit /b 1
cl /nologo /c /O2 /MD /Gy /EHsc /Zi /guard:cf /Fdimage.pdb "%~dp0image.cpp" || exit /b 1
rc /nologo /fo image.res "%~dp0image.rc" || exit /b 1
set FLAGS=/nologo /DLL /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /OPT:REF /OPT:ICF /INCREMENTAL:NO /Brepro /guard:cf /DEF:"%~dp0image.def"
link %FLAGS% /PDB:image-arm64.pdb image.obj image.res user32.lib /OUT:image-arm64.dll >nul || exit /b 1
"%TNL%" %FLAGS% /PDB:image-arm64-tnl.pdb image.obj image.res user32.lib /OUT:image-arm64-tnl.dll >nul || exit /b 1
cl /nologo /c /O2 /MD /Gy /EHsc /Zi /guard:cf /guard:ehcont /Fdfixup.pdb "%~dp0..\fixup\fixup.cpp" || exit /b 1
"%TNL%" /nologo /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /OPT:REF /OPT:ICF /INCREMENTAL:NO /Brepro /guard:cf /guard:ehcont /DELAYLOAD:user32.dll /PDB:fixup-arm64-tnl.pdb fixup.obj user32.lib delayimp.lib /OUT:fixup-arm64-tnl.exe >nul || exit /b 1
for %%n in (thunk-near thunk-filler thunk-far) do (
  "%LLVM_BIN%\llvm-mc.exe" -triple=aarch64-pc-windows-msvc -filetype=obj "%~dp0%%n.s" -o %%n.obj || exit /b 1
)
set FLAGS=/nologo /DEBUG:FULL /DEBUGTYPE:CV,FIXUP /ENTRY:start /SUBSYSTEM:CONSOLE /NODEFAULTLIB /INCREMENTAL:NO /Brepro thunk-near.obj thunk-filler.obj thunk-far.obj
link %FLAGS% /PDB:thunk-arm64.pdb /OUT:thunk-arm64.exe >nul || exit /b 1
"%TNL%" %FLAGS% /PDB:thunk-arm64-tnl.pdb /OUT:thunk-arm64-tnl.exe >nul || exit /b 1
for %%f in (image-arm64.dll image-arm64.pdb image-arm64-tnl.dll image-arm64-tnl.pdb fixup-arm64-tnl.exe fixup-arm64-tnl.pdb thunk-arm64.exe thunk-arm64.pdb thunk-arm64-tnl.exe thunk-arm64-tnl.pdb) do copy /y %%f "%OUT%\%%f" >nul || exit /b 1
exit /b 0
