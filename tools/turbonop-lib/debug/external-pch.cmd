@echo off
rem Builds the external-PCH fixtures (pch=) into testdata\coff\fold, from
rem the sources here, for turbonop-fold's tests of PCH objects outside
rem the library (crates/link/fold/src/coff/rewrite/external_tests.rs):
rem
rem   xpch-a.obj           cl /Yc /Z7: PCH A, whose users name its symbol
rem   xa1.obj ... xa3.obj  cl /Yu /Z7: its users, sharing heavy.h's records
rem   xpch-b.obj           cl /Yc /Yl- /Z7: PCH B, whose users don't
rem   xb1.obj, xb2.obj     cl /Yu /Yl- /Z7: its users, sharing heavy.h's
rem   xpch-c.obj           cl /Yc /Z7: PCH C, a large type graph
rem   xc1.obj, xc2.obj     cl /Yu /Z7: its users, reaching all of it and
rem                        sharing nothing of their own (unprofitable)
rem   xpch.lib             lib /Brepro of the three PCH objects and
rem                        msvc-pch.obj (build.cmd's), as a build that
rem                        archives its PCH objects together has them
rem   xmain.obj            the program calling every user
setlocal
rem (Run from R:, the repository mapped: see ..\..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\..\neutral.cmd" "%~f0" & exit /b)
set SRC=%~dp0
set OUT=%~dp0..\..\..\testdata\coff\fold
set PATH=%PATH%;%ProgramFiles(x86)%\Microsoft Visual Studio\Installer
for /f "usebackq delims=" %%i in (`vswhere.exe -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 >nul 2>&1 || exit /b 1
if not exist "%OUT%" mkdir "%OUT%" || exit /b 1
cd /d "%SRC%" || exit /b 1
set CL_=/nologo /c /std:c++17 /EHsc /Gy /GS- /Brepro /Od /Ob0 /Z7
cl %CL_% /Yc"xpch-a.h" /Fp:"%OUT%\xpch-a.pch" xpch-a.cpp /Fo:"%OUT%\xpch-a.obj" || exit /b 1
for %%n in (1 2 3) do (cl %CL_% /Yu"xpch-a.h" /Fp:"%OUT%\xpch-a.pch" xa%%n.cpp /Fo:"%OUT%\xa%%n.obj" || exit /b 1)
cl %CL_% /Yl- /Yc"xpch-b.h" /Fp:"%OUT%\xpch-b.pch" xpch-b.cpp /Fo:"%OUT%\xpch-b.obj" || exit /b 1
for %%n in (1 2) do (cl %CL_% /Yl- /Yu"xpch-b.h" /Fp:"%OUT%\xpch-b.pch" xb%%n.cpp /Fo:"%OUT%\xb%%n.obj" || exit /b 1)
cl %CL_% /Yc"xpch-c.h" /Fp:"%OUT%\xpch-c.pch" xpch-c.cpp /Fo:"%OUT%\xpch-c.obj" || exit /b 1
for %%n in (1 2) do (cl %CL_% /Yu"xpch-c.h" /Fp:"%OUT%\xpch-c.pch" xc%%n.cpp /Fo:"%OUT%\xc%%n.obj" || exit /b 1)
del "%OUT%\xpch-a.pch" "%OUT%\xpch-b.pch" "%OUT%\xpch-c.pch"
cl %CL_% xmain.cpp /Fo:"%OUT%\xmain.obj" || exit /b 1
cd /d "%OUT%" || exit /b 1
lib /nologo /Brepro /OUT:xpch.lib xpch-a.obj xpch-b.obj xpch-c.obj msvc-pch.obj || exit /b 1
