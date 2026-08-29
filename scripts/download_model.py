#!/usr/bin/env python3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.detector import download_model, model_status

if __name__ == "__main__":
    path = download_model()
    print(f"Installed pretrained detector: {path}")
    print(model_status())
