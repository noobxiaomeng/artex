@echo off
chcp 65001 >nul 2>&1
rem ARTEX 0.3.13 stopper: end ARTEX + stop database service.

setlocal
set "SVC=postgres-e"

echo ==========================================
echo    ARTEX 0.3.13  STOP
echo ==========================================
echo.

echo [1/2] Stopping ARTEX ...
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='cmd.exe'\" | Where-Object { $_.CommandLine -like '*run-hidden.bat*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1
taskkill /F /IM artex.exe >nul 2>&1 && echo       stopped || echo       was not running

echo [2/2] Stopping database service %SVC% ...
sc query "%SVC%" 2>nul | findstr /C:"RUNNING" >nul
if errorlevel 1 (
    echo       was not running
) else (
    net stop "%SVC%" >nul 2>&1
    if errorlevel 1 (
        echo       FAILED - run as administrator
    ) else (
        echo       stopped
    )
)

echo.
echo Done. Press any key to close.
pause >nul
exit /b 0
