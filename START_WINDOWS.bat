@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  py -3 setup_local.py || exit /b 1
)
.venv\Scripts\python.exe run_local.py
