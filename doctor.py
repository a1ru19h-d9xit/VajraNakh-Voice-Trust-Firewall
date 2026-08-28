from __future__ import annotations

import importlib
import os
import platform
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
modules = ["fastapi", "uvicorn", "argon2", "jwt", "httpx", "numpy", "soundfile", "dotenv"]

print("VAJRANAKH Local Doctor")
print("=" * 50)
print("OS:", platform.platform())
print("Python:", sys.version.replace("\n", " "))
print("Folder:", ROOT)
print("Writable:", os.access(ROOT, os.W_OK))
print("Python >= 3.10:", sys.version_info >= (3, 10))

sock = socket.socket()
try:
    available = sock.connect_ex(("127.0.0.1", 8000)) != 0
finally:
    sock.close()
print("Port 8000 free:", available)

missing = []
for name in modules:
    try:
        importlib.import_module(name)
    except Exception as exc:
        missing.append((name, str(exc)))
print("Dependencies:", "OK" if not missing else "MISSING")
for name, err in missing:
    print(f" - {name}: {err}")

try:
    from app.main import app  # noqa: F401
    print("Application import: OK")
except Exception as exc:
    print("Application import: FAILED")
    print(repr(exc))
    raise
