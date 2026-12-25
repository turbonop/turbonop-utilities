@echo off
rem Builds the Native AOT fixtures (testdata\clr\aot): Ahead.cs compiled ahead
rem of time by .NET's own compiler, ILC, and linked by Visual C++'s linker as
rem the .NET SDK does. What the compiler and the linker say of it stays in
rem target\fixtures\aot: ILC's map of what it made (obj\Ahead.map.xml), its
rem metadata (obj\Ahead.metadata.csv), and the linker's map.
rem
rem   ahead.cmd <the package's directory>
rem
rem The compiler, and the framework and runtime that it compiles in, are in the
rem NuGet package runtime.win-x64.microsoft.dotnet.ilcompiler (9.0.23 made what
rem is checked in). It isn't part of this repository: download it from
rem nuget.org, extract it, and before running it, check that each of its
rem executable files is signed by Microsoft (Get-AuthenticodeSignature).
setlocal
rem (Run from R:, the repository mapped: see ..\neutral.cmd.)
if /i not "%~d0"=="R:" (call "%~dp0..\neutral.cmd" "%~f0" "%~f1" & exit /b)
set "ILC=%~f1"
if not exist "%ILC%\tools\ilc.exe" (echo usage: ahead.cmd ^<the package's directory^> 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\clr\aot
set WORK=%~dp0..\..\target\fixtures\aot
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%" || exit /b 1
if not exist "%OUT%" mkdir "%OUT%"

for %%i in (dotnet.exe) do set "DOTNET=%%~dp$PATH:i"
if "%DOTNET%"=="" (echo dotnet is not on PATH 1>&2 & exit /b 1)
for /f "tokens=1" %%v in ('dotnet --list-sdks') do set SDK=%%v
set "CSC=%DOTNET%sdk\%SDK%\Roslyn\bincore\csc.dll"
set REFS=
for /d %%d in ("%DOTNET%packs\Microsoft.NETCore.App.Ref\8.0.*") do set "REFS=%%d\ref\net8.0"
if "%REFS%"=="" (echo no .NET 8 reference assemblies 1>&2 & exit /b 1)
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" amd64 >nul 2>&1 || exit /b 1

cd /d "%WORK%" || exit /b 1
mkdir il || exit /b 1
(for %%f in ("%REFS%\*.dll") do @echo /reference:"%%f") > refs.rsp
dotnet "%CSC%" /nologo /noconfig /nostdlib+ /deterministic /optimize+ /langversion:latest /warnaserror+ @refs.rsp ^
    /unsafe+ /target:exe /debug:portable /pdb:il\Ahead.pdb /out:il\Ahead.dll "%~dp0Ahead.cs" || exit /b 1

rem (The options are those of the SDK's for a program published in its release
rem configuration, without cultures, event sources, or texts of errors, to be
rem small.)
mkdir obj || exit /b 1
"%ILC%\tools\ilc.exe" il\Ahead.dll -o:obj\Ahead.obj -r:"%ILC%\framework\*.dll" -r:"%ILC%\sdk\*.dll" ^
    --targetos:win --targetarch:x64 --dehydrate -O --Os -g --stacktracedata --scanreflection --resilient ^
    --map:obj\Ahead.map.xml --mstat:obj\Ahead.mstat --metadatalog:obj\Ahead.metadata.csv ^
    --initassembly:System.Private.CoreLib --initassembly:System.Private.StackTraceMetadata ^
    --initassembly:System.Private.TypeLoader --initassembly:System.Private.Reflection.Execution ^
    --directpinvoke:System.Globalization.Native --directpinvoke:System.IO.Compression.Native ^
    --directpinvoke:kernel32 --export-dynamic-symbol:DotNetRuntimeDebugHeader,DATA --export-unmanaged-entrypoints ^
    --exportsfile:obj\Ahead.def --generateunmanagedentrypoints:Ahead --generateunmanagedentrypoints:System.Private.CoreLib ^
    --feature:System.Globalization.Invariant=true --feature:System.Resources.UseSystemResourceKeys=true ^
    --feature:System.Diagnostics.Tracing.EventSource.IsSupported=false ^
    --feature:System.StartupHookProvider.IsSupported=false --feature:System.Diagnostics.Debugger.IsSupported=false ^
    --runtimeknob:System.Globalization.Invariant=true --win32resourcemodule:Ahead || exit /b 1
rem (The runtime's libraries without their PDBs, which would make this one's
rem twice as large: it has the names of their functions, not their types.)
mkdir sdk || exit /b 1
rem (The PDB names the linker's temporary files.)
mkdir tmp || exit /b 1
set "TMP=%WORK%\tmp"
set "TEMP=%WORK%\tmp"
copy "%ILC%\sdk\*.lib" sdk >nul || exit /b 1
copy "%ILC%\sdk\bootstrapper.obj" sdk >nul || exit /b 1
link /nologo obj\Ahead.obj /OUT:Ahead.exe /DEF:obj\Ahead.def /LIBPATH:sdk bootstrapper.obj ^
    Runtime.WorkstationGC.lib eventpipe-disabled.lib Runtime.VxsortDisabled.lib standalonegc-disabled.lib ^
    System.Globalization.Native.Aot.lib System.IO.Compression.Native.Aot.lib zlibstatic.lib ^
    advapi32.lib bcrypt.lib crypt32.lib iphlpapi.lib kernel32.lib mswsock.lib ncrypt.lib normaliz.lib ntdll.lib ^
    ole32.lib oleaut32.lib secur32.lib user32.lib version.lib ws2_32.lib ^
    /MANIFEST:NO /MERGE:.managedcode=.text /MERGE:hydrated=.bss /DEBUG /INCREMENTAL:NO /SUBSYSTEM:CONSOLE ^
    /ENTRY:wmainCRTStartup /NOEXP /NOIMPLIB /STACK:1572864 /IGNORE:4104,4099 /CETCOMPAT ^
    /NODEFAULTLIB:libucrt.lib /DEFAULTLIB:ucrt.lib /OPT:REF /OPT:ICF /Brepro /MAP:Ahead.map || exit /b 1
.\Ahead.exe > Ahead.txt || exit /b 1
copy Ahead.exe "%OUT%" >nul || exit /b 1
copy Ahead.pdb "%OUT%" >nul || exit /b 1
exit /b 0
