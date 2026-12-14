@echo off
rem Builds the declared sections' test inputs (turbonop-lib's sections= option)
rem into testdata\turbonop-lib\sections, from the sources here: objects whose
rem dynamic initializers are in sections of their own (#pragma init_seg),
rem as a large program's own initializer vectors and registries are.
rem
rem   cl\*.obj        init_a, init_b, reg_a, reg_b, main: cl 14.52
rem                   /O1 /Gy /Z7 /MT /EHsc /std:c++17
rem   cl.lib          init_a, init_b, reg_a, reg_b, archived by lib.exe
rem   clang\*.obj     the same, clang-cl (LLVM_BIN)
rem   clang.lib       ... archived by lib.exe
rem
rem init_a and init_b put theirs in .myinit$m, reg_a and reg_b in .myreg$m:
rem a global's entry in a section that isn't a COMDAT, an inline variable's
rem in a COMDAT associative to the variable. (cl also writes an /INCLUDE of
rem each such inline variable, which gives its member side effects; clang-cl
rem doesn't.) main.cpp runs .myinit's entries in order and .myreg's, sorting
rem what they register. run.py links and runs them.
rem
rem LLVM_BIN is where clang-cl is (the default is a Release build of
rem llvm-project at C:\jm\dev\llvm-project\build-release).
setlocal
rem (Run from R:, the repository mapped: see ..\..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\..\neutral.cmd" "%~f0" & exit /b)
if not defined LLVM_BIN set LLVM_BIN=C:\jm\dev\llvm-project\build-release\bin
set SRC=%~dp0
set OUT=%~dp0..\..\..\testdata\turbonop-lib\sections
set WORK=%~dp0..\..\..\target\fixtures\turbonop-lib-sections
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 -vcvars_ver=14.52 >nul 2>&1 || exit /b 1
for %%d in ("%OUT%\cl" "%OUT%\clang" "%WORK%\cl" "%WORK%\clang") do if not exist %%d mkdir %%d || exit /b 1
cd /d "%WORK%" || exit /b 1
set SOURCES="%SRC%init_a.cpp" "%SRC%init_b.cpp" "%SRC%reg_a.cpp" "%SRC%reg_b.cpp" "%SRC%main.cpp"
set FLAGS=/nologo /c /std:c++17 /O1 /Gy /Z7 /MT /EHsc /GS- /Brepro
rem (C4075: "initializers put in unrecognized initialization area", which
rem is what the sources ask for.)
cl %FLAGS% /wd4075 %SOURCES% /Focl\ || exit /b 1
"%LLVM_BIN%\clang-cl" %FLAGS% %SOURCES% /Foclang\ || exit /b 1
for %%c in (cl clang) do (
    lib /nologo /Brepro /out:%%c.lib %%c\init_a.obj %%c\init_b.obj %%c\reg_a.obj %%c\reg_b.obj || exit /b 1
    copy /y %%c.lib "%OUT%" >nul || exit /b 1
    copy /y %%c\*.obj "%OUT%\%%c" >nul || exit /b 1
)
exit /b 0
