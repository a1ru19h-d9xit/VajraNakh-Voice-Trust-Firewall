#!/usr/bin/env python3
from __future__ import annotations

import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"


def python_in_venv() -> Path:
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def main() -> int:
    if sys.version_info < (3, 11):
        print("Python 3.11 or newer is required.", file=sys.stderr)
        return 1
    if not VENV.exists():
        print("Creating isolated virtual environment...")
        venv.EnvBuilder(with_pip=True).create(VENV)
    py = python_in_venv()
    subprocess.check_call([str(py), "-m", "pip", "install", "--upgrade", "pip"])
    subprocess.check_call([str(py), "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")])
    subprocess.check_call([str(py), str(ROOT / "scripts" / "download_model.py")], cwd=ROOT)
    print("\nSetup complete.")
    print(f"Start VAJRANAKH with: {py} {ROOT / 'run_local.py'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
