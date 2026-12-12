@echo off
cd /d "%~dp0"
echo ==========================================
echo       CYBERGUARD - Windows 11 PoC
echo ==========================================
where py >nul 2>nul
if errorlevel 1 (
  echo Python launcher not found. Install Python 3.10+ and enable Add Python to PATH.
  pause
  exit /b 1
)
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed.
  pause
  exit /b 1
)
py main.py
if errorlevel 1 (
  echo CYBERGUARD closed with an error.
  pause
)
