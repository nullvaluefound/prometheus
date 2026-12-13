@echo off
rem Prometheus sandbox setup. Double-click this file on the seed CD, then accept the Windows prompt that follows.
net session >nul 2>&1
if errorlevel 1 (
    echo Asking Windows for administrator rights...
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
if errorlevel 1 (
    echo.
    echo SETUP FAILED - the red text above says why.
) else (
    echo.
    echo SETUP SUCCEEDED - you can close this window.
)
echo.
pause
