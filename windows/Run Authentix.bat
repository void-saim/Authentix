@echo off
rem Starts Authentix without a console window. Run install.bat once first.
cd /d "%~dp0"
if not exist "%~dp0.venv\Scripts\pythonw.exe" (
    echo Authentix is not installed yet. Double-click install.bat first.
    pause
    exit /b 1
)
start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0frontend\main.py"
