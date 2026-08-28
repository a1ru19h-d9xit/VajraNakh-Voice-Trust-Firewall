from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.getenv("VAJRANAKH_DB_PATH", DATA_DIR / "vajranakh_local.db"))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).isoformat()


@contextmanager
def conn():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=WAL")
    try:
        yield db
        db.commit()
    finally:
        db.close()


def init_db() -> None:
    with conn() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT,
            display_name TEXT, auth_provider TEXT NOT NULL DEFAULT 'local',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS password_resets (
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL, used_at TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS voice_profiles (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL, notes TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS analysis_events (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            profile_id TEXT REFERENCES voice_profiles(id) ON DELETE SET NULL,
            risk_score INTEGER NOT NULL, classification TEXT NOT NULL, amount REAL NOT NULL DEFAULT 0,
            new_beneficiary INTEGER NOT NULL DEFAULT 0, privileged_action INTEGER NOT NULL DEFAULT 0,
            unknown_device INTEGER NOT NULL DEFAULT 0, caller_known INTEGER NOT NULL DEFAULT 1,
            urgency_language INTEGER NOT NULL DEFAULT 0, model_mode TEXT NOT NULL DEFAULT 'context-only',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS risk_rules (
            user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            medium_threshold INTEGER NOT NULL DEFAULT 30, high_threshold INTEGER NOT NULL DEFAULT 60,
            critical_threshold INTEGER NOT NULL DEFAULT 80, amount_medium REAL NOT NULL DEFAULT 25000,
            amount_high REAL NOT NULL DEFAULT 100000, new_beneficiary_weight INTEGER NOT NULL DEFAULT 20,
            privileged_action_weight INTEGER NOT NULL DEFAULT 25, unknown_device_weight INTEGER NOT NULL DEFAULT 15,
            unknown_caller_weight INTEGER NOT NULL DEFAULT 12, urgency_weight INTEGER NOT NULL DEFAULT 13,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            action TEXT NOT NULL, details_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_events_user_created ON analysis_events(user_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_events(user_id, created_at DESC);
        """)


def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row else None


def create_user(email: str, password_hash: str | None, provider: str = "local", display_name: str | None = None) -> dict:
    user_id, now = str(uuid.uuid4()), iso()
    with conn() as db:
        db.execute("INSERT INTO users(id,email,password_hash,display_name,auth_provider,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", (user_id,email.lower(),password_hash,display_name,provider,now,now))
        db.execute("INSERT INTO risk_rules(user_id,updated_at) VALUES(?,?)", (user_id,now))
    return get_user_by_id(user_id)


def get_user_by_email(email: str) -> dict | None:
    with conn() as db:
        return _row(db.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone())


def get_user_by_id(user_id: str) -> dict | None:
    with conn() as db:
        return _row(db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone())


def upsert_social_user(email: str, provider: str, display_name: str | None = None) -> dict:
    existing = get_user_by_email(email)
    if existing:
        with conn() as db:
            db.execute("UPDATE users SET display_name=COALESCE(?,display_name),auth_provider=?,updated_at=? WHERE id=?", (display_name,provider,iso(),existing["id"]))
        return get_user_by_id(existing["id"])
    return create_user(email,None,provider=provider,display_name=display_name)


def update_password(user_id: str, password_hash: str) -> None:
    with conn() as db:
        db.execute("UPDATE users SET password_hash=?,updated_at=? WHERE id=?", (password_hash,iso(),user_id))


def update_account(user_id: str, display_name: str | None) -> dict:
    with conn() as db:
        db.execute("UPDATE users SET display_name=?,updated_at=? WHERE id=?", (display_name,iso(),user_id))
    return get_user_by_id(user_id)


def create_session(user_id: str, token_hash: str, csrf_token: str, ttl_hours: int) -> None:
    with conn() as db:
        db.execute("INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)", (token_hash,user_id,csrf_token,iso(utcnow()+timedelta(hours=ttl_hours)),iso()))


def get_session(token_hash: str) -> dict | None:
    with conn() as db:
        row = db.execute("SELECT s.*,u.email,u.display_name,u.auth_provider FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", (token_hash,)).fetchone()
    result = _row(row)
    if not result:
        return None
    if datetime.fromisoformat(result["expires_at"]) <= utcnow():
        revoke_session(token_hash)
        return None
    return result


def revoke_session(token_hash: str) -> None:
    with conn() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))


def revoke_user_sessions(user_id: str) -> None:
    with conn() as db:
        db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


def purge_expired() -> None:
    now = iso()
    with conn() as db:
        db.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
        db.execute("DELETE FROM password_resets WHERE expires_at<=? OR used_at IS NOT NULL", (now,))


def create_password_reset(user_id: str, token_hash: str, ttl_minutes: int = 20) -> None:
    with conn() as db:
        db.execute("DELETE FROM password_resets WHERE user_id=?", (user_id,))
        db.execute("INSERT INTO password_resets(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)", (token_hash,user_id,iso(utcnow()+timedelta(minutes=ttl_minutes)),iso()))


def consume_password_reset(token_hash: str) -> dict | None:
    with conn() as db:
        row = db.execute("SELECT * FROM password_resets WHERE token_hash=?", (token_hash,)).fetchone()
        if not row:
            return None
        data = dict(row)
        if data["used_at"] or datetime.fromisoformat(data["expires_at"]) <= utcnow():
            return None
        db.execute("UPDATE password_resets SET used_at=? WHERE token_hash=?", (iso(),token_hash))
        return data


def add_profile(user_id: str, name: str, notes: str | None = None) -> dict:
    pid = str(uuid.uuid4())
    with conn() as db:
        db.execute("INSERT INTO voice_profiles(id,user_id,name,notes,created_at) VALUES(?,?,?,?,?)", (pid,user_id,name,notes,iso()))
    return get_profile(user_id,pid)


def get_profile(user_id: str, profile_id: str) -> dict | None:
    with conn() as db:
        return _row(db.execute("SELECT * FROM voice_profiles WHERE id=? AND user_id=?", (profile_id,user_id)).fetchone())


def list_profiles(user_id: str) -> list[dict]:
    with conn() as db:
        return [dict(r) for r in db.execute("SELECT * FROM voice_profiles WHERE user_id=? ORDER BY created_at DESC", (user_id,)).fetchall()]


def delete_profile(user_id: str, profile_id: str) -> bool:
    with conn() as db:
        return db.execute("DELETE FROM voice_profiles WHERE id=? AND user_id=?", (profile_id,user_id)).rowcount > 0


def get_rules(user_id: str) -> dict:
    with conn() as db:
        row = db.execute("SELECT * FROM risk_rules WHERE user_id=?", (user_id,)).fetchone()
        if not row:
            db.execute("INSERT INTO risk_rules(user_id,updated_at) VALUES(?,?)", (user_id,iso()))
            row = db.execute("SELECT * FROM risk_rules WHERE user_id=?", (user_id,)).fetchone()
        return dict(row)


def update_rules(user_id: str, values: dict[str, Any]) -> dict:
    keys=["medium_threshold","high_threshold","critical_threshold","amount_medium","amount_high","new_beneficiary_weight","privileged_action_weight","unknown_device_weight","unknown_caller_weight","urgency_weight"]
    sets=",".join(f"{k}=?" for k in keys)+",updated_at=?"
    params=[values[k] for k in keys]+[iso(),user_id]
    with conn() as db:
        db.execute(f"UPDATE risk_rules SET {sets} WHERE user_id=?", params)
    return get_rules(user_id)


def save_analysis(user_id: str, data: dict[str, Any]) -> dict:
    eid=str(uuid.uuid4())
    with conn() as db:
        db.execute("""INSERT INTO analysis_events(id,user_id,profile_id,risk_score,classification,amount,new_beneficiary,privileged_action,unknown_device,caller_known,urgency_language,model_mode,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (eid,user_id,data.get("profile_id"),int(data["risk_score"]),data["classification"],float(data.get("amount",0)),int(bool(data.get("new_beneficiary"))),int(bool(data.get("privileged_action"))),int(bool(data.get("unknown_device"))),int(bool(data.get("caller_known",True))),int(bool(data.get("urgency_language"))),data.get("model_mode","context-only"),iso()))
    return get_analysis(user_id,eid)


def get_analysis(user_id: str, event_id: str) -> dict | None:
    with conn() as db:
        return _row(db.execute("SELECT * FROM analysis_events WHERE id=? AND user_id=?", (event_id,user_id)).fetchone())


def list_analysis(user_id: str, limit: int = 100) -> list[dict]:
    with conn() as db:
        return [dict(r) for r in db.execute("SELECT * FROM analysis_events WHERE user_id=? ORDER BY created_at DESC LIMIT ?", (user_id,limit)).fetchall()]


def add_audit(user_id: str, action: str, details: dict[str, Any] | None = None) -> None:
    with conn() as db:
        db.execute("INSERT INTO audit_events(id,user_id,action,details_json,created_at) VALUES(?,?,?,?,?)", (str(uuid.uuid4()),user_id,action,json.dumps(details or {},separators=(",",":")),iso()))


def list_audit(user_id: str, limit: int = 100) -> list[dict]:
    with conn() as db:
        rows=db.execute("SELECT * FROM audit_events WHERE user_id=? ORDER BY created_at DESC LIMIT ?", (user_id,limit)).fetchall()
    out=[]
    for row in rows:
        d=dict(row)
        try: d["details"]=json.loads(d.pop("details_json"))
        except Exception: d["details"]={}
        out.append(d)
    return out
