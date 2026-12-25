@echo off
rem Builds the fixtures that .NET's own ahead-of-time compiler compiles
rem (testdata\clr\crossgen): images of several machines and systems, and a
rem composite one; with the compiler's maps of them, which the tests check
rem turbonop-clr's reading against.
rem
rem   crossgen.cmd <crossgen2.exe>
rem
rem The compiler is in the NuGet package microsoft.netcore.app.crossgen2.win-x64
rem (10.0.15 made what is checked in). It isn't part of this repository:
rem download it from nuget.org, and before running it, check the package
rem (dotnet nuget verify) and that each of its executable files is signed by
rem Microsoft (Get-AuthenticodeSignature).
setlocal
set "CROSSGEN=%~f1"
if not exist "%CROSSGEN%" (echo usage: crossgen.cmd ^<crossgen2.exe^> 1>&2 & exit /b 1)
set OUT=%~dp0..\..\testdata\clr\crossgen
set WORK=%~dp0..\..\target\fixtures\crossgen
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%\il" || exit /b 1
if not exist "%OUT%" mkdir "%OUT%"

rem The SDK (its C# compiler), the reference assemblies, and the framework
rem that the native code is for.
for %%i in (dotnet.exe) do set "DOTNET=%%~dp$PATH:i"
if "%DOTNET%"=="" (echo dotnet is not on PATH 1>&2 & exit /b 1)
for /f "tokens=1" %%v in ('dotnet --list-sdks') do set SDK=%%v
set "CSC=%DOTNET%sdk\%SDK%\Roslyn\bincore\csc.dll"
set REFS=
for /d %%d in ("%DOTNET%packs\Microsoft.NETCore.App.Ref\8.0.*") do set "REFS=%%d\ref\net8.0"
set FRAMEWORK=
for /d %%d in ("%DOTNET%shared\Microsoft.NETCore.App\10.0.*") do set "FRAMEWORK=%%d"
if "%FRAMEWORK%"=="" (echo no .NET 10 1>&2 & exit /b 1)

cd /d "%WORK%" || exit /b 1
(for %%f in ("%REFS%\*.dll") do @echo /reference:"%%f") > refs.rsp
set CS=dotnet "%CSC%" /nologo /noconfig /nostdlib+ /deterministic /optimize+ /debug- /langversion:latest /warnaserror+ @refs.rsp
%CS% /target:exe /out:il\Compiled.dll "%~dp0ReadyToRun.cs" || exit /b 1
%CS% /target:library /out:il\Extra.dll "%~dp0Extra.cs" || exit /b 1
%CS% /target:exe /out:il\Handlers.dll "%~dp0Handlers.cs" || exit /b 1

for %%t in (x64-windows x86-windows arm64-windows x64-linux arm-linux arm64-osx) do (
    mkdir %%t || exit /b 1
    for /f "tokens=1,2 delims=-" %%a in ("%%t") do (
        "%CROSSGEN%" il\Compiled.dll -o %%t\Compiled.dll -r "%FRAMEWORK%\*.dll" --targetarch %%a --targetos %%b --perfmap >nul || exit /b 1
    )
    copy /y %%t\Compiled.dll "%OUT%\%%t.dll" >nul || exit /b 1
    for %%m in (%%t\*.map) do copy /y "%%m" "%OUT%\%%t.map" >nul || exit /b 1
)

for %%t in (x64-windows x86-windows arm64-osx) do (
    mkdir %%t\handlers || exit /b 1
    for /f "tokens=1,2 delims=-" %%a in ("%%t") do (
        "%CROSSGEN%" il\Handlers.dll -o %%t\handlers\Handlers.dll -r "%FRAMEWORK%\*.dll" --targetarch %%a --targetos %%b >nul || exit /b 1
    )
    if not exist "%OUT%\handlers" mkdir "%OUT%\handlers"
    copy /y %%t\handlers\Handlers.dll "%OUT%\handlers\%%t.dll" >nul || exit /b 1
)

rem (Each component's IL is beside the composite image, as its name is
rem there.)
copy /y "%~dp0..\..\testdata\clr\Trim.dll" il\Trim.dll >nul || exit /b 1
mkdir trim || exit /b 1
"%CROSSGEN%" il\Trim.dll -o trim\Trim.dll -r "%FRAMEWORK%\*.dll" --targetarch x64 --targetos windows --perfmap >nul || exit /b 1
copy /y trim\Trim.dll "%OUT%\Trim.dll" >nul || exit /b 1
for %%m in (trim\*.map) do copy /y "%%m" "%OUT%\Trim.map" >nul || exit /b 1

mkdir composite || exit /b 1
"%CROSSGEN%" il\Compiled.dll il\Extra.dll --composite --inputbubble -o composite\composite.r2r.dll -r "%FRAMEWORK%\*.dll" --targetarch x64 --targetos windows --perfmap >nul || exit /b 1
if not exist "%OUT%\composite" mkdir "%OUT%\composite"
copy /y composite\*.dll "%OUT%\composite" >nul || exit /b 1
for %%m in (composite\*.map) do copy /y "%%m" "%OUT%\composite\composite.map" >nul || exit /b 1
exit /b 0
