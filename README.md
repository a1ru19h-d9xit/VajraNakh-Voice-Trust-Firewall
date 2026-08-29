# VAJRANAKH 2.0 — Voice Trust Firewall

VAJRANAKH is a local-first anti-spoofing application for detecting likely AI-cloned / synthetic speech. It ships with an automated installer for a real pretrained **AASIST** ONNX detector and a responsive animated web console.

## What is new

- Rebuilt FastAPI backend and SQLite persistence from zero
- Pretrained AASIST anti-spoof inference through ONNX Runtime
- Live microphone WebSocket analysis in rolling ~4-second windows
- WAV / FLAC / OGG file analysis
- Signal-quality warnings alongside model output
- Local accounts, Argon2 password hashing, CSRF protection, secure token handling
- Analysis history and audit log
- One-time local API tokens for app integrations
- Premium animated responsive UI with Home, Features, Integrations, About, Login/Sign-up, and Console
- Windows, macOS, Linux, and Docker startup paths
- No raw-audio retention in the application database

## Fastest local setup

Requires Python 3.11+.

### Windows

Double-click `START_WINDOWS.bat`.

### macOS

Double-click `RUN_VAJRANAKH.command` or run:

```bash
./RUN_VAJRANAKH.command
```

### Linux

```bash
./START_LINUX.sh
```

The first run creates `.venv`, installs pinned dependencies, downloads the verified AASIST ONNX checkpoint, verifies its SHA-256, then opens the backend at `http://127.0.0.1:8000`.

Manual setup:

```bash
python3 setup_local.py
.venv/bin/python run_local.py
```

Windows manual launch uses `.venv\\Scripts\\python.exe run_local.py`.

## Docker

```bash
docker compose up --build
```

The model and database use persistent named volumes.

## Detector semantics

The default model outputs bona-fide vs spoof logits. VAJRANAKH converts the two logits with softmax for a user-facing **confidence-like score**, but deliberately does **not** call it a calibrated probability. `LIKELY_REAL`, `UNCERTAIN`, and `LIKELY_CLONED` are evidence labels, not identity guarantees.

See `docs/MODEL.md`, `docs/PRIVACY.md`, and `docs/INTEGRATIONS.md`.

## Local tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
python -m compileall -q app scripts tests
```

Tests mock neural inference and do not need to download the model.

## Creator

Created by **Aarush Vishal Dixit** as a defensive voice-trust project focused on making anti-spoofing approachable without hiding the limits of current deepfake detection.
