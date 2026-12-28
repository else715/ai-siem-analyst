@echo off
setlocal
cd /d "%~dp0"
python -c "import sys;sys.exit(sys.version_info[:2] != (3,11))" >nul 2>nul
if errorlevel 1 (
    py -3.11 launch.py %*
) else (
    python launch.py %*
)
if errorlevel 1 (
    echo The service stopped. Check the message above. This project targets 64-bit Python 3.11.
    if not defined CI pause
    exit /b 1
)
