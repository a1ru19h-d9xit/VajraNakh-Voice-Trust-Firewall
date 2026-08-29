from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _path(name: str, default: str) -> Path:
    value = os.getenv(name, default)
    path = Path(value)
    return path if path.is_absolute() else BASE_DIR / path


@dataclass(frozen=True)
class Settings:
    host: str = os.getenv("APP_HOST", "127.0.0.1")
    port: int = int(os.getenv("APP_PORT", "8000"))
    origin: str = os.getenv("APP_ORIGIN", "http://127.0.0.1:8000").rstrip("/")
    cookie_secure: bool = os.getenv("COOKIE_SECURE", "0") == "1"
    session_ttl_hours: int = int(os.getenv("SESSION_TTL_HOURS", "12"))
    db_path: Path = _path("VAJRANAKH_DB_PATH", "data/vajranakh.db")
    model_dir: Path = _path("MODEL_DIR", "models")
    model_url: str = os.getenv(
        "AASIST_MODEL_URL",
        "https://huggingface.co/SpeechAntiSpoofingBenchmarks/AASIST/resolve/main/aasist.onnx",
    )
    model_sha256: str = os.getenv(
        "AASIST_MODEL_SHA256",
        "130e536266b7c537f9a13029e1612a9f392fd1cc827783683b6d1c062a3db5e1",
    )
    model_window_samples: int = int(os.getenv("AASIST_WINDOW_SAMPLES", "64600"))
    clone_threshold: float = float(os.getenv("CLONE_THRESHOLD", "0.65"))
    real_threshold: float = float(os.getenv("REAL_THRESHOLD", "0.35"))
    max_audio_bytes: int = int(os.getenv("MAX_AUDIO_BYTES", str(16 * 1024 * 1024)))


settings = Settings()
settings.db_path.parent.mkdir(parents=True, exist_ok=True)
settings.model_dir.mkdir(parents=True, exist_ok=True)
