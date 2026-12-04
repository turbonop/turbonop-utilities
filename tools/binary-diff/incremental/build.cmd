@echo off
rem Builds the equivalence tester's fixtures into
rem testdata\binary-diff\incremental: one program, linked by link.exe twice
rem from the same objects, /INCREMENTAL (stubs, slack) and /INCREMENTAL:NO,
rem as inc.exe/.pdb and full.exe/.pdb. The two must compare equivalent
rem (turbonop-binary-diff's Options::equivalent), and each mutation of
rem inc.exe that the tests make must not.
rem
rem The sources are turbonop-lib's equivalence fixtures'
rem (tools\turbonop-lib\equiv: switch tables, inline thread_locals, a lambda,
rem exceptions, RTTI, two functions of the same code), compiled
rem cl /Od /Z7 /RTC1 /EHsc /MDd, linked /DEBUG (link.exe
setlocal
rem (Run from R:, the repository mapped: see ..\..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\..\neutral.cmd" "%~f0" & exit /b)
set SRC=%~dp0..\..\turbonop-lib\equiv\
set OUT=%~dp0..\..\..\testdata\binary-diff\incremental
set WORK=%~dp0..\..\..\target\fixtures\binary-diff-incremental
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 >nul 2>&1 || exit /b 1
if not exist "%OUT%" mkdir "%OUT%" || exit /b 1
if not exist "%WORK%" mkdir "%WORK%" || exit /b 1
cd /d "%WORK%" || exit /b 1
cl /nologo /c /std:c++17 /Od /Z7 /RTC1 /EHsc /MDd /Brepro "%SRC%a.cpp" "%SRC%b.cpp" "%SRC%c.cpp" "%SRC%main.cpp" || exit /b 1
rem Both programs as prog.exe/.pdb here, then copied out: the PDBs record
rem their paths and command lines, alike but for /INCREMENTAL.
for %%m in (full inc) do (
  if exist prog.* del /q prog.*
  if "%%m"=="inc" (set MODE=/INCREMENTAL) else (set MODE=/INCREMENTAL:NO)
  call :link %%m || exit /b 1
)
exit /b 0

:link
link /nologo /DEBUG %MODE% main.obj a.obj b.obj c.obj /OUT:prog.exe /PDB:prog.pdb || exit /b 1
.\prog.exe || exit /b 1
copy /y prog.exe "%OUT%\%1.exe" >nul || exit /b 1
copy /y prog.pdb "%OUT%\%1.pdb" >nul || exit /b 1
exit /b 0
