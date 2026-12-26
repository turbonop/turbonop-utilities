@echo off
rem Builds turbonop-clr's fixtures (testdata\clr) with the .NET SDK's C#
rem compiler, against the .NET 8 reference assemblies, deterministically:
rem
rem   Sample.dll            (Sample.cs) a library with a little of everything,
rem                         public-signed (sample.pub), with Sample.Extra.netmodule
rem                         added, two embedded resources (a .resources file that
rem                         ResGen.cs writes, and notes.txt) and a linked one;
rem   Sample.pdb            its portable PDB;
rem   Sample.Extra.netmodule (Extra.cs) a module;
rem   Hello.exe             (Hello.cs) a 32-bit program;
rem   ReadyToRun.dll        (ReadyToRun.cs) a 64-bit program that readytorun.py
rem                         gives native code, as a ReadyToRun image has it;
rem   Debugging.dll, .pdb   (Debugging.cs, Debugging.Linked.cs) what a portable
rem                         PDB says besides lines, not optimized;
rem   Windows\Debugging.dll, .pdb   the same, with a Windows PDB;
rem   Legacy.dll            (Legacy.vb) Visual Basic's, its PDB embedded;
rem   Trim.dll              (Trim.cs) a program of which some isn't used;
rem   Trim.ran.txt          which of its methods ran, as Ran.cs lists them;
rem   TrimKinds.dll, TrimReflection.dll, and their .ran.txt   (TrimKinds.cs,
rem                         TrimReflection.cs) two more, of more of C#, and of
rem                         reflection;
rem   Case.dll              (Case.cs) names that differ only in case;
rem   oracle\ClrDump.dll    (ClrDump.cs) the oracle, System.Reflection.Metadata's
rem                         view of a file, which the tests run on the machine's
rem                         framework assemblies when there is a dotnet to run it;
rem   *.dump.txt            the oracle's output for each fixture, and
rem   opcodes.txt           its MSIL opcode table (System.Reflection.Emit's).
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" & exit /b)
set OUT=%~dp0..\..\testdata\clr
set WORK=%~dp0..\..\target\fixtures\clr
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%" || exit /b 1
if not exist "%OUT%\oracle" mkdir "%OUT%\oracle"

rem The SDK (its compiler) and the reference assemblies.
for %%i in (dotnet.exe) do set "DOTNET=%%~dp$PATH:i"
if "%DOTNET%"=="" (echo dotnet is not on PATH 1>&2 & exit /b 1)
for /f "tokens=1" %%v in ('dotnet --list-sdks') do set SDK=%%v
set "CSC=%DOTNET%sdk\%SDK%\Roslyn\bincore\csc.dll"
if not exist "%CSC%" (echo no compiler at %CSC% 1>&2 & exit /b 1)
set "VBC=%DOTNET%sdk\%SDK%\Roslyn\bincore\vbc.dll"
set REFS=
for /d %%d in ("%DOTNET%packs\Microsoft.NETCore.App.Ref\8.0.*") do set "REFS=%%d\ref\net8.0"
if "%REFS%"=="" (echo no .NET 8 reference assemblies 1>&2 & exit /b 1)

cd /d "%WORK%" || exit /b 1
(for %%f in ("%REFS%\*.dll") do @echo /reference:"%%f") > refs.rsp
set CS=dotnet "%CSC%" /nologo /noconfig /nostdlib+ /deterministic /optimize+ /langversion:latest /warnaserror+ @refs.rsp
set RUNTIMECONFIG={"runtimeOptions":{"tfm":"net8.0","rollForward":"Major","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}

%CS% /target:exe /debug- /out:ResGen.dll "%~dp0ResGen.cs" || exit /b 1
echo %RUNTIMECONFIG%> ResGen.runtimeconfig.json
dotnet ResGen.dll Sample.Strings.resources || exit /b 1

%CS% /target:module /debug- /out:Sample.Extra.netmodule "%~dp0Extra.cs" || exit /b 1
copy /y "%~dp0notes.txt" notes.txt >nul || exit /b 1
copy /y "%~dp0linked.txt" linked.txt >nul || exit /b 1
%CS% /target:library /unsafe+ /debug:portable /pdb:Sample.pdb /out:Sample.dll ^
    /keyfile:"%~dp0sample.pub" /publicsign+ /addmodule:Sample.Extra.netmodule ^
    /resource:Sample.Strings.resources /resource:notes.txt,Sample.notes.txt,private ^
    /linkresource:linked.txt,Sample.linked.txt "%~dp0Sample.cs" || exit /b 1
%CS% /target:exe /platform:x86 /debug- /out:Hello.exe "%~dp0Hello.cs" || exit /b 1
mkdir il || exit /b 1
%CS% /target:exe /platform:x64 /debug- /out:il\ReadyToRun.dll "%~dp0ReadyToRun.cs" || exit /b 1
python "%~dp0readytorun.py" il\ReadyToRun.dll ReadyToRun.dll || exit /b 1

%CS% /target:exe /optimize- /debug:portable /pdb:Debugging.pdb /out:Debugging.dll ^
    /reference:core="%REFS%\System.Runtime.dll" /embed:"%~dp0Debugging.cs" ^
    /sourcelink:"%~dp0Debugging.sourcelink.json" ^
    "%~dp0Debugging.cs" "%~dp0Debugging.Linked.cs" || exit /b 1
mkdir Windows || exit /b 1
%CS% /target:exe /optimize- /debug:full /pdb:Windows\Debugging.pdb /out:Windows\Debugging.dll ^
    /reference:core="%REFS%\System.Runtime.dll" /sourcelink:"%~dp0Debugging.sourcelink.json" ^
    "%~dp0Debugging.cs" "%~dp0Debugging.Linked.cs" || exit /b 1
rem (No My namespace: its types aren't in the reference assemblies.)
dotnet "%VBC%" /nologo /noconfig /nostdlib /nosdkpath /vbruntime- /deterministic ^
    /warnaserror+ @refs.rsp /define:_MyType=\"Empty\" /rootnamespace:Old ^
    /imports:System,Txt=System.Text /target:library /debug:embedded ^
    /out:Legacy.dll "%~dp0Legacy.vb" || exit /b 1

%CS% /target:exe /debug- /out:ClrDump.dll "%~dp0ClrDump.cs" || exit /b 1
echo %RUNTIMECONFIG%> ClrDump.runtimeconfig.json

%CS% /target:exe /debug- /out:Trim.dll "%~dp0Trim.cs" || exit /b 1
for %%p in (TrimKinds TrimReflection) do (
    %CS% /target:exe /unsafe+ /debug- /out:%%p.dll "%~dp0%%p.cs" || exit /b 1
)
rem (Not beside it: it would load it as its own.)
mkdir ran || exit /b 1
%CS% /target:exe /debug- /out:ran\Ran.dll "%~dp0Ran.cs" || exit /b 1
echo %RUNTIMECONFIG%> ran\Ran.runtimeconfig.json
for %%p in (Trim TrimKinds TrimReflection) do (
    dotnet ran\Ran.dll %%p.ran.txt %%p.dll || exit /b 1
)
copy /y Trim*.* "%OUT%" >nul || exit /b 1
%CS% /target:library /debug- /out:Case.dll "%~dp0Case.cs" || exit /b 1
copy /y Case.dll "%OUT%" >nul || exit /b 1

for %%f in (Sample.dll Sample.pdb Sample.Extra.netmodule Hello.exe ReadyToRun.dll Debugging.dll
         Debugging.pdb Legacy.dll) do (
    copy /y %%f "%OUT%\%%f" >nul || exit /b 1
    dotnet ClrDump.dll %%f > "%OUT%\%%f.dump.txt" || exit /b 1
)
if not exist "%OUT%\Windows" mkdir "%OUT%\Windows"
copy /y Windows\Debugging.* "%OUT%\Windows" >nul || exit /b 1
dotnet ClrDump.dll -opcodes > "%OUT%\opcodes.txt" || exit /b 1
copy /y ClrDump.dll "%OUT%\oracle\ClrDump.dll" >nul || exit /b 1
copy /y ClrDump.runtimeconfig.json "%OUT%\oracle\ClrDump.runtimeconfig.json" >nul || exit /b 1
exit /b 0
