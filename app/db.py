from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from .config import settings


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or now()).isoformat()


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    db = sqlite3.connect(settings.db_path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA journal_mode = WAL")
    try:
        yield db
        db.commit()
    finally:
        db.close()


def init_db() -> None:
    with connection() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                display_name TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS analyses (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                source TEXT NOT NULL,
                verdict TEXT NOT NULL,
                clone_score REAL,
                model_score REAL,
                duration_seconds REAL,
                sample_rate INTEGER,
                warnings_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS api_tokens (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                label TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                action TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_analyses_user_created ON analyses(user_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_tokens_user ON api_tokens(user_id);
            """
        )


def row(value: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(value) if value else None


def create_user(email: str, password_hash: str, display_name: str | None) -> dict[str, Any]:
    user_id = str(uuid.uuid4())
    with connection() as db:
        db.execute(
            "INSERT INTO users(id,email,password_hash,display_name,created_at) VALUES(?,?,?,?,?)",
            (user_id, email.lower(), password_hash, display_name, iso()),
        )
    return get_user_by_id(user_id)  # type: ignore[return-value]


def get_user_by_id(user_id: str) -> dict[str, Any] | None:
    with connection() as db:
        return row(db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone())


def get_user_by_email(email: str) -> dict[str, Any] | None:
    with connection() as db:
        return row(db.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone())


def create_session(user_id: str, token_hash: str, csrf: str, ttl_hours: int) -> None:
    expires = iso(now() + timedelta(hours=ttl_hours))
    with connection() as db:
        db.execute(
            "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)",
            (token_hash, user_id, csrf, expires, iso()),
        )


def get_session(token_hash: str) -> dict[str, Any] | None:
    with connection() as db:
        data = row(
            db.execute(
                "SELECT s.*,u.email,u.display_name FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                (token_hash,),
            ).fetchone()
        )
    if not data:
        return None
    if datetime.fromisoformat(data["expires_at"]) <= now():
        revoke_session(token_hash)
        return None
    return data


def revoke_session(token_hash: str) -> None:
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))


def purge_expired_sessions() -> None:
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE expires_at<=?", (iso(),))


def save_analysis(user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    analysis_id = str(uuid.uuid4())
    with connection() as db:
        db.execute(
            """INSERT INTO analyses(
                id,user_id,source,verdict,clone_score,model_score,duration_seconds,sample_rate,warnings_json,created_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                analysis_id,
                user_id,
                payload.get("source", "upload"),
                payload["verdict"],
                payload.get("clone_score"),
                payload.get("model_score"),
                payload.get("duration_seconds"),
                payload.get("sample_rate"),
                json.dumps(payload.get("warnings", [])),
                iso(),
            ),
        )
    return get_analysis(user_id, analysis_id)  # type: ignore[return-value]


def get_analysis(user_id: str, analysis_id: str) -> dict[str, Any] | None:
    with connection() as db:
        item = row(db.execute("SELECT * FROM analyses WHERE id=? AND user_id=?", (analysis_id, user_id)).fetchone())
    if item:
        item["warnings"] = json.loads(item.pop("warnings_json"))
    return item


def list_analyses(user_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with connection() as db:
        items = [dict(r) for r in db.execute(
            "SELECT * FROM analyses WHERE user_id=? ORDER BY created_at DESC LIMIT ?", (user_id, limit)
        ).fetchall()]
    for item in items:
        item["warnings"] = json.loads(item.pop("warnings_json"))
    return items


def create_api_token(user_id: str, token_hash: str, label: str) -> str:
    token_id = str(uuid.uuid4())
    with connection() as db:
        db.execute(
            "INSERT INTO api_tokens(id,user_id,token_hash,label,created_at) VALUES(?,?,?,?,?)",
            (token_id, user_id, token_hash, label, iso()),
        )
    return token_id


def list_api_tokens(user_id: str) -> list[dict[str, Any]]:
    with connection() as db:
        return [dict(r) for r in db.execute(
            "SELECT id,label,created_at,last_used_at FROM api_tokens WHERE user_id=? ORDER BY created_at DESC", (user_id,)
        ).fetchall()]


def authenticate_api_token(token_hash: str) -> dict[str, Any] | None:
    with connection() as db:
        item = row(db.execute(
            "SELECT t.*,u.email,u.display_name FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=?",
            (token_hash,),
        ).fetchone())
        if item:
            db.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (iso(), item["id"]))
    return item


def revoke_api_token(user_id: str, token_id: str) -> bool:
    with connection() as db:
        return db.execute("DELETE FROM api_tokens WHERE id=? AND user_id=?", (token_id, user_id)).rowcount > 0


def audit(user_id: str, action: str, details: dict[str, Any] | None = None) -> None:
    with connection() as db:
        db.execute(
            "INSERT INTO audit_events(id,user_id,action,details_json,created_at) VALUES(?,?,?,?,?)",
            (str(uuid.uuid4()), user_id, action, json.dumps(details or {}, separators=(",", ":")), iso()),
        )


def list_audit(user_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with connection() as db:
        items = [dict(r) for r in db.execute(
            "SELECT * FROM audit_events WHERE user_id=? ORDER BY created_at DESC LIMIT ?", (user_id, limit)
        ).fetchall()]
    for item in items:
        item["details"] = json.loads(item.pop("details_json"))
    return items
