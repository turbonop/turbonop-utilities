@echo off
rem compare-images on a folded library whose two members both hold a class's
rem two constructors, each with an exception funclet: the PDB names both
rem funclets `Box::Box'::`1'::dtor$0, so compare-images labels them with
rem their module, and folding moves them with the constructors into
rem turbonop_lib0. compare-images pairs such labels in address order (before,
rem the moved funclets, their unwind data, and the constructors' unwind
rem data matched nothing: 19 failures). The program prints 4 either way.
rem
rem   run.cmd <turbonop-lib.exe> <hexcavator.exe> [<testdata dir>]
rem
rem Outputs in out\; with a third argument, the two programs are copied
rem there as lib.exe/.pdb and fold.exe/.pdb (testdata\turbonop-lib\funclets:
rem compare-images's funclets test).
setlocal
cd /d "%~dp0"
if "%~2"=="" (echo usage: run.cmd ^<turbonop-lib.exe^> ^<hexcavator.exe^> & exit /b 2)
call "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat" -vcvars_ver=14.52 >nul 2>nul
if not exist out mkdir out
cd out
cl /nologo /c /Od /Z7 /EHsc /MD /Brepro ..\a.cpp ..\b.cpp ..\main.cpp >nul || exit /b 1
lib /nologo /Brepro /OUT:lib.lib a.obj b.obj || exit /b 1
"%~1" lib /nologo /Brepro /TURBONOP:compact /TURBONOP:strict /TURBONOP:min-saving=0 /TURBONOP:size-guard=off /TURBONOP:max-members=none /OUT:fold.lib a.obj b.obj || exit /b 1
for %%k in (lib fold) do (
  if not exist %%k mkdir %%k
  copy /y %%k.lib %%k\x.lib >nul
)
rem Both links in one directory, of a library of one name, so that only
rem the library's contents differ. Sections aligned to 256 KiB, so that
rem every RVA is above 0x40000: a small image's RVAs often read as text (a
rem word of printable bytes and NULs), which compare-images doesn't take
rem for an RVA.
for %%k in (lib fold) do (
  copy /y %%k\x.lib x.lib >nul
  link /nologo /DEBUG /Brepro /INCREMENTAL:NO /ALIGN:0x40000 /OUT:m.exe main.obj x.lib || exit /b 1
  move /y m.exe %%k\m.exe >nul
  move /y m.pdb %%k\m.pdb >nul
  %%k\m.exe
)
"%~1" compare-images lib\m.exe lib\m.pdb fold\m.exe fold\m.pdb > compare-images.txt
echo compare-images: exit %errorlevel% (compare-images.txt)
"%~2" diff -only functions lib\m.exe fold\m.exe > by-name.txt
echo hexcavator diff -only functions: exit %errorlevel% (by-name.txt)
if "%~3"=="" exit /b 0
if not exist "%~3" mkdir "%~3"
for %%k in (lib fold) do (
  copy /y %%k\m.exe "%~3\%%k.exe" >nul
  copy /y %%k\m.pdb "%~3\%%k.pdb" >nul
)
