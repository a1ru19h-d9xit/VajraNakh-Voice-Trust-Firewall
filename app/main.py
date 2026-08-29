from __future__ import annotations

import io
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import numpy as np
import soundfile as sf
from fastapi import Cookie, Depends, FastAPI, File, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field, model_validator
from starlette.middleware.sessions import SessionMiddleware

from . import db
from .config import Settings
from .risk import score_context
from .security import digest, hash_password, new_token, valid_password, verify_password

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
SETTINGS = Settings.from_env()
SESSION_COOKIE = "vajranakh_local_session"


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    db.purge_expired()
    yield


app = FastAPI(title="VAJRANAKH", version="2.0.0-beta", lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=SETTINGS.session_secret, same_site="lax", https_only=SETTINGS.cookie_secure)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    display_name: str | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def strong_password(self):
        if not valid_password(self.password):
            raise ValueError("Password must include letters and numbers")
        return self


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ForgotIn(BaseModel):
    email: EmailStr


class ResetIn(BaseModel):
    token: str = Field(min_length=32, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)

    @model_validator(mode="after")
    def strong_password(self):
        if not valid_password(self.new_password):
            raise ValueError("Password must include letters and numbers")
        return self


class AccountIn(BaseModel):
    display_name: str | None = Field(default=None, max_length=100)


class ProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    notes: str | None = Field(default=None, max_length=500)


class ContextIn(BaseModel):
    amount: float = Field(default=0, ge=0)
    profile_id: str | None = None
    new_beneficiary: bool = False
    privileged_action: bool = False
    unknown_device: bool = False
    caller_known: bool = True
    urgency_language: bool = False


class RulesIn(BaseModel):
    medium_threshold: int = Field(ge=1, le=98)
    high_threshold: int = Field(ge=2, le=99)
    critical_threshold: int = Field(ge=3, le=100)
    amount_medium: float = Field(ge=0)
    amount_high: float = Field(ge=0)
    new_beneficiary_weight: int = Field(ge=0, le=100)
    privileged_action_weight: int = Field(ge=0, le=100)
    unknown_device_weight: int = Field(ge=0, le=100)
    unknown_caller_weight: int = Field(ge=0, le=100)
    urgency_weight: int = Field(ge=0, le=100)

    @model_validator(mode="after")
    def validate_ordering(self):
        if not self.medium_threshold < self.high_threshold < self.critical_threshold:
            raise ValueError("Thresholds must satisfy medium < high < critical")
        if self.amount_medium > self.amount_high:
            raise ValueError("amount_medium must be <= amount_high")
        return self


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {"id": user["id"], "email": user["email"], "display_name": user.get("display_name"), "auth_provider": user.get("auth_provider", "local")}


def current_session(vajranakh_local_session: str | None = Cookie(default=None)) -> dict:
    if not vajranakh_local_session:
        raise HTTPException(401, "Authentication required")
    session = db.get_session(digest(vajranakh_local_session))
    if not session:
        raise HTTPException(401, "Session expired")
    return session


def csrf_session(user: dict = Depends(current_session), x_csrf_token: str | None = Header(default=None)) -> dict:
    if not x_csrf_token or not secrets.compare_digest(x_csrf_token, user["csrf_token"]):
        raise HTTPException(403, "CSRF validation failed")
    return user


def issue_session(response: Response, user_id: str) -> str:
    raw = new_token(48)
    csrf = new_token(32)
    db.create_session(user_id, digest(raw), csrf, SETTINGS.session_ttl_hours)
    response.set_cookie(SESSION_COOKIE, raw, httponly=True, samesite="lax", secure=SETTINGS.cookie_secure, max_age=SETTINGS.session_ttl_hours * 3600, path="/")
    return csrf


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), payment=(), usb=(), microphone=(self)"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; media-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    return response


@app.get("/")
def landing():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/reset")
def reset_page():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "product": "VAJRANAKH", "version": app.version, "mode": "local-beta", "detector": "not_configured"}


@app.get("/api/config")
def config():
    return {"mode": "local-beta", "origin": SETTINGS.app_origin, "oauth": {"google": False, "microsoft": False, "apple": False}, "forgot_password": True, "dev_reset_link": SETTINGS.dev_show_reset_link, "anti_spoof_model": "not_configured", "audio_retention": "none", "lan_hint": None}


@app.post("/api/auth/register")
def register(payload: RegisterIn, response: Response):
    email = payload.email.lower()
    if db.get_user_by_email(email):
        raise HTTPException(409, "An account already exists for this email")
    user = db.create_user(email, hash_password(payload.password), payload.display_name)
    csrf = issue_session(response, user["id"])
    db.add_audit(user["id"], "account_created", {"provider": "local"})
    return {"ok": True, "csrf_token": csrf, "user": public_user(user)}


@app.post("/api/auth/login")
def login(payload: LoginIn, response: Response):
    user = db.get_user_by_email(payload.email.lower())
    if not user or not user.get("password_hash") or not verify_password(user["password_hash"], payload.password):
        raise HTTPException(401, "Invalid email or password")
    csrf = issue_session(response, user["id"])
    db.add_audit(user["id"], "login", {"provider": "local"})
    return {"ok": True, "csrf_token": csrf, "user": public_user(user)}


@app.post("/api/auth/logout")
def logout(response: Response, user: dict = Depends(csrf_session), vajranakh_local_session: str | None = Cookie(default=None)):
    if vajranakh_local_session:
        db.revoke_session(digest(vajranakh_local_session))
    response.delete_cookie(SESSION_COOKIE, path="/")
    db.add_audit(user["user_id"], "logout")
    return {"ok": True}


@app.get("/api/auth/me")
def me(user: dict = Depends(current_session)):
    account = db.get_user_by_id(user["user_id"])
    return {"user": public_user(account), "csrf_token": user["csrf_token"]}


@app.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotIn):
    result: dict[str, Any] = {"ok": True, "message": "If the account exists, a reset link is available."}
    user = db.get_user_by_email(payload.email.lower())
    if not user:
        return result
    raw = new_token(48)
    db.create_password_reset(user["id"], digest(raw))
    if SETTINGS.dev_show_reset_link:
        result["dev_reset_url"] = f"{SETTINGS.app_origin}/reset?token={raw}"
    return result


@app.post("/api/auth/reset-password")
def reset_password(payload: ResetIn):
    record = db.consume_password_reset(digest(payload.token))
    if not record:
        raise HTTPException(400, "Reset token is invalid or expired")
    db.update_password(record["user_id"], hash_password(payload.new_password))
    db.revoke_user_sessions(record["user_id"])
    db.add_audit(record["user_id"], "password_reset")
    return {"ok": True}


@app.get("/auth/{provider}/start")
def disabled_oauth(provider: str):
    raise HTTPException(503, f"{provider.title()} login is intentionally disabled in the local beta.")


@app.get("/api/account")
def get_account(user: dict = Depends(current_session)):
    return public_user(db.get_user_by_id(user["user_id"]))


@app.put("/api/account")
def update_account(payload: AccountIn, user: dict = Depends(csrf_session)):
    account = db.update_account(user["user_id"], payload.display_name)
    db.add_audit(user["user_id"], "account_updated")
    return public_user(account)


@app.get("/api/profiles")
def profiles(user: dict = Depends(current_session)):
    return db.list_profiles(user["user_id"])


@app.post("/api/profiles")
def create_profile(payload: ProfileIn, user: dict = Depends(csrf_session)):
    profile = db.add_profile(user["user_id"], payload.name.strip(), payload.notes)
    db.add_audit(user["user_id"], "profile_created", {"profile_id": profile["id"]})
    return profile


@app.delete("/api/profiles/{profile_id}")
def delete_profile(profile_id: str, user: dict = Depends(csrf_session)):
    if not db.delete_profile(user["user_id"], profile_id):
        raise HTTPException(404, "Profile not found")
    db.add_audit(user["user_id"], "profile_deleted", {"profile_id": profile_id})
    return {"ok": True}


@app.get("/api/rules")
def get_rules(user: dict = Depends(current_session)):
    return db.get_rules(user["user_id"])


@app.put("/api/rules")
def put_rules(payload: RulesIn, user: dict = Depends(csrf_session)):
    rules = db.update_rules(user["user_id"], payload.model_dump())
    db.add_audit(user["user_id"], "rules_updated")
    return rules


@app.post("/api/analyze-context")
def analyze_context(payload: ContextIn, user: dict = Depends(csrf_session)):
    if payload.profile_id and not db.get_profile(user["user_id"], payload.profile_id):
        raise HTTPException(404, "Profile not found")
    rules = db.get_rules(user["user_id"])
    risk_score, classification = score_context(payload, rules)
    event = db.save_analysis(user["user_id"], {**payload.model_dump(), "risk_score": risk_score, "classification": classification, "model_mode": "context-only"})
    db.add_audit(user["user_id"], "context_analyzed", {"event_id": event["id"], "classification": classification})
    return event


@app.get("/api/events")
def events(limit: int = Query(default=100, ge=1, le=500), user: dict = Depends(current_session)):
    return db.list_analysis(user["user_id"], limit)


@app.get("/api/audit")
def audit(limit: int = Query(default=100, ge=1, le=500), user: dict = Depends(current_session)):
    return db.list_audit(user["user_id"], limit)


@app.post("/api/audio/inspect")
async def inspect_audio(file: UploadFile = File(...), user: dict = Depends(csrf_session)):
    raw = await file.read(SETTINGS.max_audio_bytes + 1)
    if len(raw) > SETTINGS.max_audio_bytes:
        raise HTTPException(413, "Audio file is too large")
    try:
        samples, sample_rate = sf.read(io.BytesIO(raw), dtype="float32", always_2d=False)
    except Exception as exc:
        raise HTTPException(400, "Unsupported or invalid audio file") from exc
    audio = np.asarray(samples, dtype=np.float32)
    if audio.ndim > 1:
        audio = np.mean(audio, axis=1)
    if audio.size == 0 or sample_rate <= 0:
        raise HTTPException(400, "Audio file contains no samples")
    abs_audio = np.abs(audio)
    peak = float(np.max(abs_audio))
    rms = float(np.sqrt(np.mean(np.square(audio))))
    clipping_fraction = float(np.mean(abs_audio >= 0.999))
    silence_fraction = float(np.mean(abs_audio <= 0.001))
    duration = float(audio.size / sample_rate)
    db.add_audit(user["user_id"], "audio_inspected", {"sample_rate": int(sample_rate), "duration_seconds": round(duration, 3)})
    return {"duration_seconds": round(duration, 3), "sample_rate": int(sample_rate), "channels": 1, "rms": round(rms, 6), "peak": round(peak, 6), "clipping_fraction": round(clipping_fraction, 6), "silence_fraction": round(silence_fraction, 6), "model_mode": "quality-inspection-only", "anti_spoof_model": "not_configured", "raw_audio_retained": False}
