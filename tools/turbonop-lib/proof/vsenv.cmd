@echo off
rem Runs a command in the Visual Studio x64 environment (MSVC 14.52): vsenv.cmd <command> [args...]
set "VSE="
for %%e in (Enterprise Professional Community) do if not defined VSE if exist "C:\Program Files\Microsoft Visual Studio\18\%%e\VC\Auxiliary\Build\vcvars64.bat" set "VSE=%%e"
call "C:\Program Files\Microsoft Visual Studio\18\%VSE%\VC\Auxiliary\Build\vcvars64.bat" -vcvars_ver=14.52 >nul || exit /b 1
%*
