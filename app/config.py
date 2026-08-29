from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    app_env: str = os.getenv("APP_ENV", "development").strip().lower()
    app_host: str = os.getenv("APP_HOST", "127.0.0.1").strip()
    app_port: int = _int("APP_PORT", 8000)
    app_origin: str = os.getenv("APP_ORIGIN", "http://127.0.0.1:8000").rstrip("/")
    cookie_secure: bool = _bool("COOKIE_SECURE", False)
    session_ttl_hours: int = max(1, min(_int("SESSION_TTL_HOURS", 12), 24 * 30))
    db_path: Path = Path(os.getenv("VAJRANAKH_DB_PATH", str(BASE_DIR / "data" / "vajranakh_v3.db"))).expanduser()
    model_dir: Path = Path(os.getenv("MODEL_DIR", str(BASE_DIR / "models"))).expanduser()
    model_url: str = os.getenv(
        "AASIST_MODEL_URL",
        "https://huggingface.co/SpeechAntiSpoofingBenchmarks/AASIST/resolve/main/aasist.onnx",
    )
    model_sha256: str = os.getenv(
        "AASIST_MODEL_SHA256",
        "130e536266b7c537f9a13029e1612a9f392fd1cc827783683b6d1c062a3db5e1",
    ).lower()
    model_window_samples: int = max(16000, _int("AASIST_WINDOW_SAMPLES", 64600))
    clone_threshold: float = min(max(_float("CLONE_THRESHOLD", 0.65), 0.5), 0.99)
    real_threshold: float = min(max(_float("REAL_THRESHOLD", 0.35), 0.01), 0.5)
    max_audio_bytes: int = max(1024 * 1024, _int("MAX_AUDIO_BYTES", 16 * 1024 * 1024))
    default_retention_days: int = max(1, min(_int("DEFAULT_RETENTION_DAYS", 30), 3650))
    rate_limit_per_minute: int = max(10, min(_int("RATE_LIMIT_PER_MINUTE", 120), 5000))
    auth_rate_limit_per_minute: int = max(3, min(_int("AUTH_RATE_LIMIT_PER_MINUTE", 12), 120))
    dev_show_reset_link: bool = _bool("DEV_SHOW_RESET_LINK", True)
    smtp_host: str = os.getenv("SMTP_HOST", "").strip()
    smtp_port: int = _int("SMTP_PORT", 587)
    smtp_username: str = os.getenv("SMTP_USERNAME", "").strip()
    smtp_password: str = os.getenv("SMTP_PASSWORD", "")
    smtp_from: str = os.getenv("SMTP_FROM", "").strip()
    smtp_starttls: bool = _bool("SMTP_STARTTLS", True)
    google_client_id: str = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    google_client_secret: str = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    microsoft_client_id: str = os.getenv("MICROSOFT_CLIENT_ID", "").strip()
    microsoft_client_secret: str = os.getenv("MICROSOFT_CLIENT_SECRET", "").strip()
    microsoft_tenant: str = os.getenv("MICROSOFT_TENANT", "common").strip() or "common"
    apple_client_id: str = os.getenv("APPLE_CLIENT_ID", "").strip()
    apple_team_id: str = os.getenv("APPLE_TEAM_ID", "").strip()
    apple_key_id: str = os.getenv("APPLE_KEY_ID", "").strip()
    apple_private_key: str = os.getenv("APPLE_PRIVATE_KEY", "").replace("\\n", "\n").strip()

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"


settings = Settings()
settings.db_path.parent.mkdir(parents=True, exist_ok=True)
settings.model_dir.mkdir(parents=True, exist_ok=True)
