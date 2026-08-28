#!/bin/bash
# VAJRANAKH one-click macOS launcher.
# Keeps the terminal open on errors so failures are visible instead of disappearing.
set -u
cd "$(dirname "$0")" || exit 1

pause_on_error() {
  code=$?
  if [ "$code" -ne 0 ]; then
    echo
    echo "VAJRANAKH could not start (error $code)."
    echo "Copy the error shown above if you need help."
    echo
    read -r -p "Press Return to close this window..." _
  fi
  exit "$code"
}
trap pause_on_error EXIT

clear 2>/dev/null || true
echo "=============================================================="
echo " VAJRANAKH Local Beta - macOS launcher"
echo "=============================================================="
echo

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is not installed or is not on PATH."
  echo "Install Python 3.10 or newer from python.org, then run this file again."
  exit 20
fi

PYVER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)'; then
  echo "Python $PYVER is too old. VAJRANAKH requires Python 3.10+."
  exit 21
fi

echo "Python $PYVER found."

if [ ! -d .venv ]; then
  echo "Creating local Python environment..."
  python3 -m venv .venv || exit 22
fi

source .venv/bin/activate || exit 23

echo "Checking dependencies..."
python -m pip install --disable-pip-version-check -q -r requirements.txt || {
  echo
  echo "Dependency installation failed. Check your internet connection and try again."
  exit 24
}

if [ ! -f .env ]; then
  cp .env.example .env || exit 25
fi

echo "Starting VAJRANAKH..."
echo
python run_local.py
code=$?
trap - EXIT
if [ "$code" -ne 0 ]; then
  echo
  echo "VAJRANAKH stopped with error $code."
  read -r -p "Press Return to close this window..." _
fi
exit "$code"
