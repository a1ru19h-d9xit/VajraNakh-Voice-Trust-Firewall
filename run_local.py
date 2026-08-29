#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
import threading
import webbrowser

import uvicorn

from app.config import settings
from app.detector import DetectorError, download_model, model_status


def main() -> int:
    status = model_status()
    if not status["ready"]:
        print("VAJRANAKH: pretrained detector is missing; downloading verified AASIST ONNX model...")
        try:
            download_model()
        except DetectorError as exc:
            print(f"Model setup failed: {exc}", file=sys.stderr)
            print("You can retry with: python scripts/download_model.py", file=sys.stderr)
            return 2
    url = f"http://{settings.host}:{settings.port}"
    print(f"VAJRANAKH local console: {url}")
    if os.getenv("AUTO_OPEN_BROWSER", "1") == "1" and settings.host in {"127.0.0.1", "localhost"}:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, reload=os.getenv("DEV_RELOAD", "0") == "1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
