@echo off
rem Builds --pull=preserve's real-object fixture into
rem testdata\turbonop-lib\preserve, from the sources here (see run.py):
rem
rem   preserve.lib   a_init, b_plain, c_init, d_ref, e_init_ref, f_vt: cl
rem                  14.52 /Od /Z7 /Gy /MT /EHsc /std:c++17, archived by
rem                  lib.exe /Brepro in that order (a_init first: the
rem                  member the index names for every shared name has an
rem                  initializer)
setlocal
rem (Run from R:, the repository mapped: see ..\..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\..\neutral.cmd" "%~f0" & exit /b)
set SRC=%~dp0
set OUT=%~dp0..\..\..\testdata\turbonop-lib\preserve
set WORK=%~dp0..\..\..\target\fixtures\turbonop-lib-preserve
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 -vcvars_ver=14.52 >nul 2>&1 || exit /b 1
for %%d in ("%OUT%" "%WORK%") do if not exist %%d mkdir %%d || exit /b 1
cd /d "%WORK%" || exit /b 1
cl /nologo /c /std:c++17 /Od /Z7 /Gy /MT /EHsc /GS- /Brepro "%SRC%a_init.cpp" "%SRC%b_plain.cpp" "%SRC%c_init.cpp" "%SRC%d_ref.cpp" "%SRC%e_init_ref.cpp" "%SRC%f_vt.cpp" || exit /b 1
rem (lib.exe writes its command line's objects last first.)
lib /nologo /Brepro /out:preserve.lib f_vt.obj e_init_ref.obj d_ref.obj c_init.obj b_plain.obj a_init.obj || exit /b 1
copy /y preserve.lib "%OUT%" >nul || exit /b 1
exit /b 0
