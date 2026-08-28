@echo off
setlocal
cd /d "%~dp0"
title VAJRANAKH Local Beta

echo ==============================================================
echo  VAJRANAKH Local Beta - Windows launcher
echo ==============================================================
echo.
where py >nul 2>nul
if %errorlevel%==0 (
  set "PY=py -3"
) else (
  where python >nul 2>nul
  if errorlevel 1 (
    echo Python 3 is not installed or not on PATH.
    echo Install Python 3.10 or newer from python.org and try again.
    pause
    exit /b 20
  )
  set "PY=python"
)

if not exist .venv (
  echo Creating local Python environment...
  %PY% -m venv .venv
  if errorlevel 1 goto :fail
)
call .venv\Scripts\activate.bat

echo Checking dependencies...
python -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed. Check your internet connection.
  goto :fail
)
if not exist .env copy /Y .env.example .env >nul

echo Starting VAJRANAKH...
python run_local.py
if errorlevel 1 goto :fail
exit /b 0

:fail
echo.
echo VAJRANAKH could not start. Copy the error above if you need help.
pause
exit /b 1
