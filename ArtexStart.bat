@echo off
chcp 65001 >nul 2>&1
rem ARTEX 0.3.27 launcher: start database service + ARTEX, then open browser.
rem Designed for double-click use.

setlocal
set "ARTEXDIR=E:\ARTEX"
set "LOGDIR=E:\artex-logs"
set "SVC=postgres-e"
set "URL=http://127.0.0.1:8787"
rem LLM stream idle timeout in seconds (SDK default 60; through the relay the first token often waits longer).
set "ARTEX_LLM_SSE_IDLE_SECONDS=180"

if not exist "%LOGDIR%" mkdir "%LOGDIR%"

echo ==========================================
echo    ARTEX 0.3.27  START
echo ==========================================
echo.

rem ---------- 1. database service ----------
echo [1/3] Database service %SVC% ...
sc query "%SVC%" 2>nul | findstr /C:"RUNNING" >nul
if not errorlevel 1 goto pgreally

echo       not running, starting ...
net start "%SVC%" >nul 2>&1
ping -n 7 127.0.0.1 >nul
sc query "%SVC%" 2>nul | findstr /C:"RUNNING" >nul
if errorlevel 1 (
    echo.
    echo   [FAILED] Cannot start database service.
    echo   Try: right-click this file - "Run as administrator".
    echo   Log: %LOGDIR%\pg.log
    echo.
    pause
    exit /b 1
)
:pgreally
echo       ready

rem ---------- 2. ARTEX ----------
echo [2/3] ARTEX application ...
netstat -ano 2>nul | findstr LISTENING | findstr ":8787" >nul
if not errorlevel 1 (
    echo       already running, skipped
    goto waitready
)
cd /d "%ARTEXDIR%"
start "ARTEX daemon" /min cmd /c "run-hidden.bat"
echo       started

rem ---------- 3. wait for port ----------
:waitready
echo [3/3] Waiting for service ...
set /a n=0
:loop
netstat -ano 2>nul | findstr LISTENING | findstr ":8787" >nul
if not errorlevel 1 goto ready
set /a n+=1
if %n% GEQ 30 (
    echo.
    echo   [FAILED] Port 8787 not ready within 30 seconds.
    echo   Log: %LOGDIR%\artex-console.log
    echo.
    pause
    exit /b 1
)
ping -n 2 127.0.0.1 >nul
goto loop

:ready
echo.
echo   ------------------------------------------
echo   STARTED SUCCESSFULLY
echo   URL: %URL%
echo   ------------------------------------------
echo   Window closes in 3 seconds, browser opening
echo.
start "" "%URL%"
ping -n 4 127.0.0.1 >nul
exit /b 0
