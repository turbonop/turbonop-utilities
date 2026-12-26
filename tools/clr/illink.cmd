@echo off
rem What Microsoft's own trimmer (ILLink, which PublishTrimmed runs) leaves of
rem the programs Trim.dll, TrimKinds.dll, and TrimReflection.dll that build.cmd
rem made: testdata\clr\illink. The framework is trimmed with them, as a
rem self-contained program's is, and isn't kept.
rem
rem   illink.cmd <the package's directory>
rem
rem The trimmer is in the NuGet package Microsoft.NET.ILLink.Tasks (11.0.0 made
rem what is checked in). It isn't part of this repository: download it from
rem nuget.org, extract it, and before running it, check that each of its
rem executable files is signed by Microsoft (Get-AuthenticodeSignature).
setlocal
set "ILLINK=%~f1\tools\net\illink.dll"
if not exist "%ILLINK%" (echo usage: illink.cmd ^<the package's directory^> 1>&2 & exit /b 1)
set IN=%~dp0..\..\testdata\clr
set WORK=%~dp0..\..\target\fixtures\illink
if exist "%WORK%" rmdir /s /q "%WORK%"
mkdir "%WORK%" || exit /b 1
if not exist "%IN%\illink" mkdir "%IN%\illink"

for %%i in (dotnet.exe) do set "DOTNET=%%~dp$PATH:i"
if "%DOTNET%"=="" (echo dotnet is not on PATH 1>&2 & exit /b 1)
for /d %%d in ("%DOTNET%shared\Microsoft.NETCore.App\11.0.*") do set "FRAMEWORK=%%d"
if "%FRAMEWORK%"=="" (echo no .NET 11 framework 1>&2 & exit /b 1)

rem (What it warns of is in the programs on purpose: they find members by
rem reflection that it can't see.)
for %%p in (Trim TrimKinds TrimReflection) do (
    dotnet "%ILLINK%" -a %%p entrypoint -reference "%IN%\%%p.dll" -d "%FRAMEWORK%" ^
        --trim-mode link --action link --deterministic --singlewarn ^
        -out "%WORK%\%%p" > "%WORK%\%%p.txt" 2>&1 || (type "%WORK%\%%p.txt" 1>&2 & exit /b 1)
    copy /y "%WORK%\%%p\%%p.dll" "%IN%\illink" >nul || exit /b 1
)
exit /b 0
