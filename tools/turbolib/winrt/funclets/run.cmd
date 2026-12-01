@echo off
rem compare-images on a folded library whose two members both hold a class's
rem two constructors, each with an exception funclet: the PDB names both
rem funclets `Box::Box'::`1'::dtor$0, so compare-images labels them with
rem their module, and the copies folding moved to turbolib0 match nothing
rem (the funclets, their unwind data, the constructors' unwind data). The
rem program prints 4 either way; hexcavator diff finds the functions and
rem data the same by name. Also shows link.exe choosing another CRT
rem module's LF_UDT_MOD_SRC_LINE (_LARGE_INTEGER: winnt.h or ntdef.h) once
rem the types are in turbolib's precompiled-types member.
rem
rem   run.cmd <turbolib.exe> <hexcavator.exe>   (outputs in out\)
setlocal
cd /d "%~dp0"
if "%~2"=="" (echo usage: run.cmd ^<turbolib.exe^> ^<hexcavator.exe^> & exit /b 2)
call "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat" -vcvars_ver=14.52 >nul 2>nul
if not exist out mkdir out
cd out
cl /nologo /c /Od /Z7 /EHsc /Brepro ..\a.cpp ..\b.cpp ..\main.cpp >nul || exit /b 1
lib /nologo /Brepro /OUT:lib.lib a.obj b.obj || exit /b 1
"%~1" lib /nologo /Brepro /TURBOLIB:compact /TURBOLIB:strict /TURBOLIB:min-saving=0 /TURBOLIB:size-guard=off /TURBOLIB:max-members=none /OUT:fold.lib a.obj b.obj || exit /b 1
for %%k in (lib fold) do (
  if not exist %%k mkdir %%k
  copy /y %%k.lib %%k\x.lib >nul
)
rem Both links in one directory, of a library of one name, so that only
rem the library's contents differ.
for %%k in (lib fold) do (
  copy /y %%k\x.lib x.lib >nul
  link /nologo /DEBUG /Brepro /INCREMENTAL:NO /OUT:m.exe main.obj x.lib || exit /b 1
  move /y m.exe %%k\m.exe >nul
  move /y m.pdb %%k\m.pdb >nul
  %%k\m.exe
)
"%~1" compare-images lib\m.exe lib\m.pdb fold\m.exe fold\m.pdb > compare-images.txt
echo compare-images: exit %errorlevel% (compare-images.txt)
"%~2" diff -only functions lib\m.exe fold\m.exe > by-name.txt
echo hexcavator diff -only functions: exit %errorlevel% (by-name.txt)
