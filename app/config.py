from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    app_origin: str
    db_path: Path
    session_secret: str
    session_ttl_hours: int
    dev_show_reset_link: bool
    max_audio_bytes: int
    cookie_secure: bool

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = BASE_DIR / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        return cls(
            app_origin=os.getenv("APP_ORIGIN", "http://127.0.0.1:8000").rstrip("/"),
            db_path=Path(os.getenv("VAJRANAKH_DB_PATH", data_dir / "vajranakh_local.db")),
            session_secret=os.getenv("SESSION_SECRET", "local-dev-session-secret-change-me"),
            session_ttl_hours=int(os.getenv("SESSION_TTL_HOURS", "12")),
            dev_show_reset_link=os.getenv("DEV_SHOW_RESET_LINK", "1") == "1",
            max_audio_bytes=int(os.getenv("MAX_AUDIO_BYTES", str(12 * 1024 * 1024))),
            cookie_secure=os.getenv("COOKIE_SECURE", "0") == "1",
        )
