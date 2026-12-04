@echo off
chcp 65001 >nul 2>&1
rem ARTEX hidden daemon wrapper: restarts artex.exe on abnormal exit.
rem Launched by ArtexStart.bat; stop via ArtexStop.bat.

setlocal enabledelayedexpansion
cd /d "%~dp0"

set "BIN=artex.exe"
set "LOG=E:\artex-logs\artex-console.log"
set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

if not exist "%BIN%" exit /b 1
if not exist "E:\artex-logs" mkdir "E:\artex-logs"

:loop
"%BIN%" >> "%LOG%" 2>&1
set "code=!ERRORLEVEL!"

if "!code!"=="0" exit /b 0

if "!code!"=="%RESTART_CODE%" (
	echo [artex] restart requested >> "%LOG%"
	set /a delay=1
	goto loop
)

echo [artex] crashed ^(code=!code!^), retry in !delay!s >> "%LOG%"
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
