@echo off
rem One-click installer for Authentix on Windows. Double-click this file.
rem   install.bat              install or update, add Desktop and Start Menu shortcuts
rem   install.bat -Uninstall   remove the shortcuts
title Authentix installer
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_windows.ps1" %*
if errorlevel 1 (
    echo.
    echo Installation failed. Read the message above, fix it, then run install.bat again.
    pause
    exit /b 1
)
echo.
echo Authentix is installed. Start it from the Desktop icon, the Start Menu, or "Run Authentix.bat".
choice /c YN /n /m "Start Authentix now? [Y/N] "
if errorlevel 2 exit /b 0
start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0frontend\main.py"
