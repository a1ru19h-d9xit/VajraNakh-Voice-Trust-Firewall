from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from .config import settings

SCHEMA_VERSION = 1


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None = None) -> str:
    return (value or utcnow()).isoformat()


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    db = sqlite3.connect(settings.db_path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA journal_mode = WAL")
    db.execute("PRAGMA synchronous = NORMAL")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _row(value: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(value) if value else None


def init_db() -> None:
    with connection() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS schema_meta (
                version INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT,
                display_name TEXT NOT NULL,
                auth_provider TEXT NOT NULL DEFAULT 'local',
                email_verified INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_profiles (
                user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                organisation TEXT,
                role TEXT,
                country TEXT,
                timezone TEXT,
                preferred_language TEXT,
                bio TEXT,
                retention_days INTEGER NOT NULL DEFAULT 30,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oauth_states (
                state_hash TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS call_sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                channel TEXT NOT NULL,
                label TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                analysis_count INTEGER NOT NULL DEFAULT 0,
                max_clone_score REAL,
                final_verdict TEXT,
                final_note TEXT,
                started_at TEXT NOT NULL,
                ended_at TEXT
            );
            CREATE TABLE IF NOT EXISTS analyses (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                call_id TEXT REFERENCES call_sessions(id) ON DELETE SET NULL,
                source TEXT NOT NULL,
                verdict TEXT NOT NULL,
                clone_score REAL,
                model_score REAL,
                duration_seconds REAL,
                sample_rate INTEGER,
                quality_json TEXT NOT NULL DEFAULT '{}',
                segments_json TEXT NOT NULL DEFAULT '[]',
                warnings_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS call_feedback (
                id TEXT PRIMARY KEY,
                call_id TEXT NOT NULL UNIQUE REFERENCES call_sessions(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                rating INTEGER NOT NULL,
                outcome TEXT NOT NULL,
                detection_correct INTEGER,
                comments TEXT,
                follow_up_consent INTEGER NOT NULL DEFAULT 0,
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
                user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                action TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_resets_user ON password_resets(user_id);
            CREATE INDEX IF NOT EXISTS idx_calls_user_started ON call_sessions(user_id, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_analyses_user_created ON analyses(user_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_analyses_call ON analyses(call_id);
            CREATE INDEX IF NOT EXISTS idx_tokens_user ON api_tokens(user_id);
            CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_events(user_id, created_at DESC);
            """
        )
        count = db.execute("SELECT COUNT(*) FROM schema_meta").fetchone()[0]
        if count == 0:
            db.execute("INSERT INTO schema_meta(version,created_at) VALUES(?,?)", (SCHEMA_VERSION, iso()))
        else:
            version = db.execute("SELECT version FROM schema_meta LIMIT 1").fetchone()[0]
            if version != SCHEMA_VERSION:
                raise RuntimeError(f"Unsupported database schema version {version}; expected {SCHEMA_VERSION}")


def create_user(
    email: str,
    password_hash: str | None,
    display_name: str,
    provider: str = "local",
    email_verified: bool = False,
) -> dict[str, Any]:
    user_id = str(uuid.uuid4())
    stamp = iso()
    with connection() as db:
        db.execute(
            "INSERT INTO users(id,email,password_hash,display_name,auth_provider,email_verified,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
            (user_id, email.lower(), password_hash, display_name.strip(), provider, int(email_verified), stamp, stamp),
        )
        db.execute(
            "INSERT INTO user_profiles(user_id,retention_days,updated_at) VALUES(?,?,?)",
            (user_id, settings.default_retention_days, stamp),
        )
    return get_user_by_id(user_id)  # type: ignore[return-value]


def upsert_social_user(email: str, display_name: str, provider: str) -> dict[str, Any]:
    existing = get_user_by_email(email)
    stamp = iso()
    if existing:
        with connection() as db:
            db.execute(
                "UPDATE users SET display_name=COALESCE(NULLIF(?,''),display_name), email_verified=1, updated_at=? WHERE id=?",
                (display_name.strip(), stamp, existing["id"]),
            )
        return get_user_by_id(existing["id"])  # type: ignore[return-value]
    return create_user(email, None, display_name or email.split("@", 1)[0], provider=provider, email_verified=True)


def get_user_by_id(user_id: str) -> dict[str, Any] | None:
    with connection() as db:
        return _row(db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone())


def get_user_by_email(email: str) -> dict[str, Any] | None:
    with connection() as db:
        return _row(db.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email.lower(),)).fetchone())


def update_password(user_id: str, password_hash: str) -> None:
    with connection() as db:
        db.execute("UPDATE users SET password_hash=?,updated_at=? WHERE id=?", (password_hash, iso(), user_id))


def update_profile(user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    stamp = iso()
    with connection() as db:
        db.execute(
            "UPDATE users SET display_name=?,updated_at=? WHERE id=?",
            (payload["display_name"].strip(), stamp, user_id),
        )
        db.execute(
            """INSERT INTO user_profiles(user_id,organisation,role,country,timezone,preferred_language,bio,retention_days,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET
                organisation=excluded.organisation, role=excluded.role, country=excluded.country,
                timezone=excluded.timezone, preferred_language=excluded.preferred_language,
                bio=excluded.bio, retention_days=excluded.retention_days, updated_at=excluded.updated_at""",
            (
                user_id,
                payload.get("organisation"),
                payload.get("role"),
                payload.get("country"),
                payload.get("timezone"),
                payload.get("preferred_language"),
                payload.get("bio"),
                int(payload.get("retention_days", settings.default_retention_days)),
                stamp,
            ),
        )
    return get_profile(user_id)


def get_profile(user_id: str) -> dict[str, Any]:
    with connection() as db:
        item = _row(
            db.execute(
                """SELECT u.id,u.email,u.display_name,u.auth_provider,u.email_verified,u.created_at,
                p.organisation,p.role,p.country,p.timezone,p.preferred_language,p.bio,p.retention_days,p.updated_at
                FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?""",
                (user_id,),
            ).fetchone()
        )
    if not item:
        raise KeyError("User not found")
    return item


def create_session(user_id: str, token_hash: str, csrf_token: str, ttl_hours: int) -> None:
    with connection() as db:
        db.execute(
            "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)",
            (token_hash, user_id, csrf_token, iso(utcnow() + timedelta(hours=ttl_hours)), iso()),
        )


def get_session(token_hash: str) -> dict[str, Any] | None:
    with connection() as db:
        item = _row(
            db.execute(
                "SELECT s.*,u.email,u.display_name,u.auth_provider FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                (token_hash,),
            ).fetchone()
        )
    if not item:
        return None
    if datetime.fromisoformat(item["expires_at"]) <= utcnow():
        revoke_session(token_hash)
        return None
    return item


def revoke_session(token_hash: str) -> None:
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))


def revoke_user_sessions(user_id: str) -> None:
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


def create_password_reset(user_id: str, token_hash: str, ttl_minutes: int = 20) -> None:
    with connection() as db:
        db.execute("DELETE FROM password_resets WHERE user_id=?", (user_id,))
        db.execute(
            "INSERT INTO password_resets(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",
            (token_hash, user_id, iso(utcnow() + timedelta(minutes=ttl_minutes)), iso()),
        )


def consume_password_reset(token_hash: str) -> dict[str, Any] | None:
    with connection() as db:
        item = _row(db.execute("SELECT * FROM password_resets WHERE token_hash=?", (token_hash,)).fetchone())
        if not item:
            return None
        if item["used_at"] or datetime.fromisoformat(item["expires_at"]) <= utcnow():
            return None
        db.execute("UPDATE password_resets SET used_at=? WHERE token_hash=?", (iso(), token_hash))
        return item


def create_oauth_state(provider: str, state_hash: str, nonce: str, ttl_minutes: int = 10) -> None:
    with connection() as db:
        db.execute(
            "INSERT INTO oauth_states(state_hash,provider,nonce,expires_at,created_at) VALUES(?,?,?,?,?)",
            (state_hash, provider, nonce, iso(utcnow() + timedelta(minutes=ttl_minutes)), iso()),
        )


def consume_oauth_state(state_hash: str, provider: str) -> dict[str, Any] | None:
    with connection() as db:
        item = _row(
            db.execute("SELECT * FROM oauth_states WHERE state_hash=? AND provider=?", (state_hash, provider)).fetchone()
        )
        if not item:
            return None
        db.execute("DELETE FROM oauth_states WHERE state_hash=?", (state_hash,))
    if datetime.fromisoformat(item["expires_at"]) <= utcnow():
        return None
    return item


def create_call(user_id: str, channel: str, label: str | None) -> dict[str, Any]:
    call_id = str(uuid.uuid4())
    with connection() as db:
        db.execute(
            "INSERT INTO call_sessions(id,user_id,channel,label,status,started_at) VALUES(?,?,?,?,?,?)",
            (call_id, user_id, channel, label, "active", iso()),
        )
    return get_call(user_id, call_id)  # type: ignore[return-value]


def get_call(user_id: str, call_id: str) -> dict[str, Any] | None:
    with connection() as db:
        return _row(db.execute("SELECT * FROM call_sessions WHERE id=? AND user_id=?", (call_id, user_id)).fetchone())


def list_calls(user_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with connection() as db:
        return [dict(r) for r in db.execute(
            "SELECT * FROM call_sessions WHERE user_id=? ORDER BY started_at DESC LIMIT ?", (user_id, limit)
        ).fetchall()]


def end_call(user_id: str, call_id: str, final_note: str | None = None) -> dict[str, Any] | None:
    with connection() as db:
        current = _row(db.execute("SELECT * FROM call_sessions WHERE id=? AND user_id=?", (call_id, user_id)).fetchone())
        if not current:
            return None
        analyses = db.execute(
            "SELECT clone_score,verdict FROM analyses WHERE call_id=? AND user_id=? ORDER BY created_at ASC",
            (call_id, user_id),
        ).fetchall()
        scores = [float(r["clone_score"]) for r in analyses if r["clone_score"] is not None]
        final_verdict = None
        if analyses:
            verdicts = [r["verdict"] for r in analyses]
            if "LIKELY_CLONED" in verdicts:
                final_verdict = "LIKELY_CLONED"
            elif "UNCERTAIN" in verdicts:
                final_verdict = "UNCERTAIN"
            else:
                final_verdict = "LIKELY_REAL"
        db.execute(
            "UPDATE call_sessions SET status='ended',analysis_count=?,max_clone_score=?,final_verdict=?,final_note=?,ended_at=? WHERE id=? AND user_id=?",
            (len(analyses), max(scores) if scores else None, final_verdict, final_note, iso(), call_id, user_id),
        )
    return get_call(user_id, call_id)


def save_analysis(user_id: str, payload: dict[str, Any], call_id: str | None = None) -> dict[str, Any]:
    if call_id and not get_call(user_id, call_id):
        raise KeyError("Call not found")
    analysis_id = str(uuid.uuid4())
    quality = payload.get("quality", {})
    with connection() as db:
        db.execute(
            """INSERT INTO analyses(
                id,user_id,call_id,source,verdict,clone_score,model_score,duration_seconds,sample_rate,
                quality_json,segments_json,warnings_json,created_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                analysis_id,
                user_id,
                call_id,
                payload.get("source", "upload"),
                payload["verdict"],
                payload.get("clone_score"),
                payload.get("model_score"),
                payload.get("duration_seconds"),
                payload.get("sample_rate"),
                json.dumps(quality, separators=(",", ":")),
                json.dumps(payload.get("segments", []), separators=(",", ":")),
                json.dumps(payload.get("warnings", []), separators=(",", ":")),
                iso(),
            ),
        )
    return get_analysis(user_id, analysis_id)  # type: ignore[return-value]


def _decode_analysis(item: dict[str, Any]) -> dict[str, Any]:
    item["quality"] = json.loads(item.pop("quality_json"))
    item["segments"] = json.loads(item.pop("segments_json"))
    item["warnings"] = json.loads(item.pop("warnings_json"))
    return item


def get_analysis(user_id: str, analysis_id: str) -> dict[str, Any] | None:
    with connection() as db:
        item = _row(db.execute("SELECT * FROM analyses WHERE id=? AND user_id=?", (analysis_id, user_id)).fetchone())
    return _decode_analysis(item) if item else None


def list_analyses(user_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with connection() as db:
        items = [dict(r) for r in db.execute(
            "SELECT * FROM analyses WHERE user_id=? ORDER BY created_at DESC LIMIT ?", (user_id, limit)
        ).fetchall()]
    return [_decode_analysis(item) for item in items]


def clear_analyses(user_id: str) -> int:
    with connection() as db:
        count = db.execute("DELETE FROM analyses WHERE user_id=?", (user_id,)).rowcount
    return count


def save_feedback(user_id: str, call_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    call = get_call(user_id, call_id)
    if not call:
        raise KeyError("Call not found")
    if call["status"] != "ended":
        raise ValueError("End the call before submitting feedback")
    feedback_id = str(uuid.uuid4())
    with connection() as db:
        db.execute(
            """INSERT INTO call_feedback(id,call_id,user_id,rating,outcome,detection_correct,comments,follow_up_consent,created_at)
            VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(call_id) DO UPDATE SET rating=excluded.rating,outcome=excluded.outcome,
            detection_correct=excluded.detection_correct,comments=excluded.comments,
            follow_up_consent=excluded.follow_up_consent,created_at=excluded.created_at""",
            (
                feedback_id,
                call_id,
                user_id,
                int(payload["rating"]),
                payload["outcome"],
                None if payload.get("detection_correct") is None else int(bool(payload["detection_correct"])),
                payload.get("comments"),
                int(bool(payload.get("follow_up_consent"))),
                iso(),
            ),
        )
    with connection() as db:
        return dict(db.execute("SELECT * FROM call_feedback WHERE call_id=? AND user_id=?", (call_id, user_id)).fetchone())


def get_feedback(user_id: str, call_id: str) -> dict[str, Any] | None:
    with connection() as db:
        return _row(db.execute("SELECT * FROM call_feedback WHERE call_id=? AND user_id=?", (call_id, user_id)).fetchone())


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
        item = _row(
            db.execute(
                "SELECT t.*,u.email,u.display_name FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=?",
                (token_hash,),
            ).fetchone()
        )
        if item:
            db.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (iso(), item["id"]))
    return item


def revoke_api_token(user_id: str, token_id: str) -> bool:
    with connection() as db:
        return db.execute("DELETE FROM api_tokens WHERE id=? AND user_id=?", (token_id, user_id)).rowcount > 0


def audit(user_id: str | None, action: str, details: dict[str, Any] | None = None) -> None:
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


def export_user_data(user_id: str) -> dict[str, Any]:
    user = get_profile(user_id)
    return {
        "profile": user,
        "calls": list_calls(user_id, 10000),
        "analyses": list_analyses(user_id, 10000),
        "audit": list_audit(user_id, 10000),
        "api_tokens": list_api_tokens(user_id),
    }


def delete_user(user_id: str) -> bool:
    with connection() as db:
        return db.execute("DELETE FROM users WHERE id=?", (user_id,)).rowcount > 0


def purge_expired() -> None:
    stamp = iso()
    one_year_ago = iso(utcnow() - timedelta(days=365))
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE expires_at<=?", (stamp,))
        db.execute("DELETE FROM password_resets WHERE expires_at<=? OR used_at IS NOT NULL", (stamp,))
        db.execute("DELETE FROM oauth_states WHERE expires_at<=?", (stamp,))
        db.execute("DELETE FROM audit_events WHERE created_at<?", (one_year_ago,))
        users = db.execute("SELECT user_id,retention_days FROM user_profiles").fetchall()
        for user in users:
            cutoff = iso(utcnow() - timedelta(days=max(1, int(user["retention_days"]))))
            db.execute("DELETE FROM analyses WHERE user_id=? AND created_at<?", (user["user_id"], cutoff))
