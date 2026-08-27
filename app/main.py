from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import smtplib
import ssl
import time
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta
from email.message import EmailMessage
from typing import Optional

import librosa
import numpy as np
import soundfile as sf
from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .audio import cosine_similarity, extract_features, speaker_embedding
from .database import (
    BASE,
    close_call_session,
    consume_otp,
    count_recent_otp_requests,
    create_auth_session,
    create_call_session,
    create_otp_challenge,
    create_voice_profile,
    database_ok,
    delete_voice_profile,
    fail_otp_attempt,
    get_or_create_user,
    get_user_by_session,
    get_voice_profile,
    init_database,
    latest_otp_challenge,
    list_incidents,
    list_sessions,
    list_voice_profiles,
    load_enrollment,
    log_security_event,
    purge_expired_auth_records,
    revoke_auth_session,
    save_analysis,
    save_enrollment,
    save_operator_event,
    update_call_session,
    update_user_profile,
    utcnow,
)
from .model_adapter import AntiSpoofModel
from .risk import Context, fuse_risk

STATIC = BASE / "static"
MAX_UPLOAD_BYTES = int(os.getenv("MAX_ENROLLMENT_UPLOAD_BYTES", "10485760"))
AUTH_COOKIE = "vajranakh_session"
CSRF_COOKIE = "vajranakh_csrf"
OTP_TTL_MINUTES = int(os.getenv("OTP_TTL_MINUTES", "10"))
SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "12"))
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1").strip() != "0"
AUTH_PEPPER = os.getenv("AUTH_PEPPER", "")
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "0").strip() == "1"
BIND_SESSION_IP = os.getenv("BIND_SESSION_IP", "0").strip() == "1"
PUBLIC_ORIGIN = os.getenv("PUBLIC_ORIGIN", "").strip().rstrip("/")
EXPOSE_API_DOCS = os.getenv("EXPOSE_API_DOCS", "0").strip() == "1"
REGISTRATION_MODE = os.getenv("REGISTRATION_MODE", "public").strip().lower()
AUTH_ALLOWED_EMAILS = {v.strip().lower() for v in os.getenv("AUTH_ALLOWED_EMAILS", "").split(",") if v.strip()}
AUTH_ALLOWED_DOMAINS = {v.strip().lower().lstrip("@") for v in os.getenv("AUTH_ALLOWED_DOMAINS", "").split(",") if v.strip()}
ALLOWED_HOSTS = [v.strip() for v in os.getenv("ALLOWED_HOSTS", "").split(",") if v.strip()]
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_database()
    purge_expired_auth_records()
    yield


app = FastAPI(
    title="VAJRANAKH Voice Trust Firewall",
    version="0.7.0",
    lifespan=lifespan,
    docs_url="/docs" if EXPOSE_API_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if EXPOSE_API_DOCS else None,
)
if ALLOWED_HOSTS:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
model = AntiSpoofModel()


class OtpRequestIn(BaseModel):
    email: str = Field(min_length=5, max_length=254)


class OtpVerifyIn(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class ProfileCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)


class AccountProfileIn(BaseModel):
    display_name: Optional[str] = Field(default=None, max_length=100)


class OperatorEventIn(BaseModel):
    session_id: Optional[str] = Field(default=None, max_length=40)
    event_type: str = Field(min_length=1, max_length=40)
    severity: str = Field(default="INFO", min_length=1, max_length=20)
    detail: str = Field(default="", max_length=2000)


def digest(value: str) -> str:
    return hashlib.sha256((AUTH_PEPPER + value).encode("utf-8")).hexdigest()


def smtp_config_ready() -> bool:
    return bool(os.getenv("SMTP_HOST", "").strip() and os.getenv("OTP_FROM_EMAIL", "").strip())


def registration_allows(email: str) -> bool:
    if REGISTRATION_MODE == "public":
        return True
    if REGISTRATION_MODE == "closed":
        return False
    if REGISTRATION_MODE == "allowlist":
        return email in AUTH_ALLOWED_EMAILS or email.rsplit("@", 1)[-1] in AUTH_ALLOWED_DOMAINS
    return False


def security_config_ready() -> bool:
    if len(AUTH_PEPPER) < 32 or not PUBLIC_ORIGIN or not smtp_config_ready():
        return False
    if REGISTRATION_MODE not in {"public", "allowlist", "closed"}:
        return False
    if REGISTRATION_MODE == "allowlist" and not (AUTH_ALLOWED_EMAILS or AUTH_ALLOWED_DOMAINS):
        return False
    return True


def request_ip(request: Request) -> str:
    if TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if forwarded:
            return forwarded
    return request.client.host if request.client else "unknown"


def websocket_ip(ws: WebSocket) -> str:
    if TRUST_PROXY_HEADERS:
        forwarded = ws.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if forwarded:
            return forwarded
    return ws.client.host if ws.client else "unknown"


def normalize_email(value: str) -> str:
    email = value.strip().lower()
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise HTTPException(400, "Enter a valid email address")
    return email


def send_otp_email(email: str, code: str) -> None:
    host = os.getenv("SMTP_HOST", "").strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    sender = os.getenv("OTP_FROM_EMAIL", "").strip()
    use_tls = os.getenv("SMTP_STARTTLS", "1").strip() != "0"
    if not host or not sender:
        raise RuntimeError("OTP email delivery is not configured")

    message = EmailMessage()
    message["Subject"] = "Your VAJRANAKH verification code"
    message["From"] = sender
    message["To"] = email
    message.set_content(
        f"Your VAJRANAKH sign-in code is {code}.\n\n"
        f"It expires in {OTP_TTL_MINUTES} minutes. If you did not request this code, ignore this email."
    )
    with smtplib.SMTP(host, port, timeout=10) as smtp:
        smtp.ehlo()
        if use_tls:
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        smtp.send_message(message)


def safe_uuid(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise HTTPException(400, "Invalid profile id") from exc


def auth_for_request(request: Request, token: Optional[str]) -> Optional[dict]:
    if not token:
        return None
    ip_hash = digest(request_ip(request)) if BIND_SESSION_IP else None
    ua_hash = digest(request.headers.get("user-agent", ""))
    return get_user_by_session(digest(token), ip_hash, ua_hash)


def require_user(request: Request, vajranakh_session: Optional[str] = Cookie(default=None)) -> dict:
    user = auth_for_request(request, vajranakh_session)
    if not user:
        raise HTTPException(401, "Authentication required")
    return user


def require_csrf(x_csrf_token: Optional[str] = Header(default=None), vajranakh_csrf: Optional[str] = Cookie(default=None)) -> None:
    if not x_csrf_token or not vajranakh_csrf or not hmac.compare_digest(x_csrf_token, vajranakh_csrf):
        raise HTTPException(403, "CSRF validation failed")


def pcm16_to_float(data: bytes) -> np.ndarray:
    if len(data) % 2:
        data = data[:-1]
    if not data:
        return np.zeros(0, dtype=np.float32)
    return np.frombuffer(data, dtype="<i2").astype(np.float32) / 32768.0


def parse_context(payload: dict) -> Context:
    return Context(
        transaction_amount=float(payload.get("transaction_amount", 0) or 0),
        new_beneficiary=bool(payload.get("new_beneficiary", False)),
        privileged_action=bool(payload.get("privileged_action", False)),
        unknown_device=bool(payload.get("unknown_device", False)),
        caller_known=bool(payload.get("caller_known", True)),
        urgency_language=bool(payload.get("urgency_language", False)),
    )


def context_dict(context: Context) -> dict:
    return {
        "transaction_amount": context.transaction_amount,
        "new_beneficiary": context.new_beneficiary,
        "privileged_action": context.privileged_action,
        "unknown_device": context.unknown_device,
        "caller_known": context.caller_known,
        "urgency_language": context.urgency_language,
    }


def analyze_window(y: np.ndarray, sr: int, user_id: str, profile_id: Optional[str], context: Context):
    if y.size < int(sr * 0.8):
        return None
    y16 = librosa.resample(y, orig_sr=sr, target_sr=16000) if sr != 16000 else y
    features = extract_features(y16, 16000)
    model_result = model.predict(y16)

    spk_match = None
    if profile_id:
        enrolled = load_enrollment(user_id, profile_id)
        if enrolled is not None:
            try:
                spk_match = cosine_similarity(enrolled, speaker_embedding(y16, 16000))
            except ValueError:
                spk_match = None

    result = fuse_risk(features, context, model_result.score, spk_match, model_result.mode)
    return {
        "timestamp": time.time(),
        "risk": result.to_dict(),
        "audio": features.to_dict(),
        "model_detail": model_result.detail,
    }


@app.middleware("http")
async def launch_security(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and PUBLIC_ORIGIN:
        origin = request.headers.get("origin", "").rstrip("/")
        if origin and origin != PUBLIC_ORIGIN:
            return JSONResponse({"detail": "Origin validation failed"}, status_code=403)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "microphone=(self), camera=(), geolocation=(), payment=(), usb=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Origin-Agent-Cluster"] = "?1"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self' ws: wss:; media-src 'self' blob:; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'; manifest-src 'self'"
    )
    response.headers["Cache-Control"] = "no-store"
    if request.url.path.startswith(("/api", "/app", "/login")):
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/")
def landing():
    return FileResponse(STATIC / "landing.html")


@app.get("/login")
def login_page(request: Request, vajranakh_session: Optional[str] = Cookie(default=None)):
    if auth_for_request(request, vajranakh_session):
        return RedirectResponse("/app", status_code=302)
    return FileResponse(STATIC / "login.html")


@app.get("/app")
def console(request: Request, vajranakh_session: Optional[str] = Cookie(default=None)):
    if not auth_for_request(request, vajranakh_session):
        return RedirectResponse("/login", status_code=302)
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok" if database_ok() else "degraded", "product": "VAJRANAKH", "version": app.version}


@app.get("/api/security/status")
def security_status(_: dict = Depends(require_user)):
    return {
        "database": "ok" if database_ok() else "unavailable",
        "anti_spoof_model": "configured" if model.available else "not_configured",
        "auth": "email_otp",
        "registration_mode": REGISTRATION_MODE,
        "production_auth_ready": security_config_ready(),
        "api_docs": "enabled" if EXPOSE_API_DOCS else "disabled",
        "security_principle": "high-risk actions require independent verification",
    }


@app.post("/api/auth/request-otp")
def request_otp(payload: OtpRequestIn, request: Request):
    if COOKIE_SECURE and not security_config_ready():
        raise HTTPException(503, "Secure authentication is not fully configured")

    email = normalize_email(payload.email)
    ip_hash = digest(request_ip(request))
    ua_hash = digest(request.headers.get("user-agent", ""))
    email_count, ip_count = count_recent_otp_requests(email, ip_hash)

    if email_count >= 5 or ip_count >= 20:
        log_security_event("OTP_REQUEST", "RATE_LIMITED", ip_hash, email)
        raise HTTPException(429, "Too many code requests. Try again later.")

    if not registration_allows(email):
        log_security_event("OTP_REQUEST", "DENIED", ip_hash, "registration policy")
        return {"ok": True, "expires_in_seconds": OTP_TTL_MINUTES * 60}

    code = f"{secrets.randbelow(1_000_000):06d}"
    try:
        send_otp_email(email, code)
    except Exception as exc:
        log_security_event("OTP_REQUEST", "DELIVERY_FAILED", ip_hash, str(exc)[:300])
        raise HTTPException(503, "OTP delivery is temporarily unavailable") from exc

    create_otp_challenge(email, digest(code), utcnow() + timedelta(minutes=OTP_TTL_MINUTES), ip_hash, ua_hash)
    log_security_event("OTP_REQUEST", "SENT", ip_hash, email)
    return {"ok": True, "expires_in_seconds": OTP_TTL_MINUTES * 60}


@app.post("/api/auth/verify-otp")
def verify_otp(payload: OtpVerifyIn, request: Request, response: Response):
    if COOKIE_SECURE and not security_config_ready():
        raise HTTPException(503, "Secure authentication is not fully configured")

    email = normalize_email(payload.email)
    ip_hash = digest(request_ip(request))
    ua_hash = digest(request.headers.get("user-agent", ""))
    challenge = latest_otp_challenge(email)

    if not challenge or not registration_allows(email):
        log_security_event("OTP_VERIFY", "NO_CHALLENGE", ip_hash, email)
        raise HTTPException(401, "Invalid or expired code")
    if challenge["ip_hash"] != ip_hash or challenge["ua_hash"] != ua_hash:
        log_security_event("OTP_VERIFY", "CLIENT_MISMATCH", ip_hash, email)
        raise HTTPException(401, "Invalid or expired code")
    if challenge["expires_at"] <= utcnow() or challenge["attempts"] >= 5:
        log_security_event("OTP_VERIFY", "EXPIRED_OR_LOCKED", ip_hash, email)
        raise HTTPException(401, "Invalid or expired code")
    if not hmac.compare_digest(challenge["code_hash"], digest(payload.code)):
        fail_otp_attempt(challenge["id"])
        log_security_event("OTP_VERIFY", "FAILED", ip_hash, email)
        raise HTTPException(401, "Invalid or expired code")

    consume_otp(challenge["id"])
    user = get_or_create_user(email)
    token = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    expires = utcnow() + timedelta(hours=SESSION_TTL_HOURS)
    create_auth_session(user["id"], digest(token), expires, ip_hash, ua_hash)

    response.set_cookie(AUTH_COOKIE, token, max_age=SESSION_TTL_HOURS * 3600, httponly=True, secure=COOKIE_SECURE, samesite="strict", path="/")
    response.set_cookie(CSRF_COOKIE, csrf, max_age=SESSION_TTL_HOURS * 3600, httponly=False, secure=COOKIE_SECURE, samesite="strict", path="/")
    log_security_event("OTP_VERIFY", "SUCCESS", ip_hash, email, user["id"])
    return {"ok": True, "user": {"email": user["email"], "display_name": user.get("display_name"), "role": user["role"]}}


@app.get("/api/auth/me")
def me(user: dict = Depends(require_user)):
    return {"user": {"email": user["email"], "display_name": user.get("display_name"), "role": user["role"], "expires_at": user["expires_at"]}}


@app.patch("/api/account")
def account_profile(payload: AccountProfileIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
    return {"user": update_user_profile(user["user_id"], payload.display_name)}


@app.post("/api/auth/logout")
def logout(response: Response, request: Request, _: None = Depends(require_csrf), vajranakh_session: Optional[str] = Cookie(default=None)):
    if vajranakh_session:
        revoke_auth_session(digest(vajranakh_session))
    response.delete_cookie(AUTH_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    log_security_event("LOGOUT", "SUCCESS", digest(request_ip(request)))
    return {"ok": True}


@app.get("/api/profiles")
def profiles(limit: int = 100, user: dict = Depends(require_user)):
    return {"items": list_voice_profiles(user["user_id"], max(1, min(limit, 200)))}


@app.post("/api/profiles")
def create_profile(payload: ProfileCreateIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
    try:
        profile = create_voice_profile(user["user_id"], payload.name)
    except ValueError as exc:
        raise HTTPException(409 if "already exists" in str(exc) else 400, str(exc)) from exc
    return {"profile": profile}


@app.delete("/api/profiles/{profile_id}")
def remove_profile(profile_id: str, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
    profile_id = safe_uuid(profile_id)
    if not delete_voice_profile(user["user_id"], profile_id):
        raise HTTPException(404, "Voice profile not found")
    return {"ok": True}


@app.get("/api/incidents")
def incidents(limit: int = 50, user: dict = Depends(require_user)):
    return {"items": list_incidents(user["user_id"], max(1, min(limit, 200)))}


@app.get("/api/sessions")
def sessions(limit: int = 50, user: dict = Depends(require_user)):
    return {"items": list_sessions(user["user_id"], max(1, min(limit, 200)))}


@app.post("/api/events")
def operator_event(payload: OperatorEventIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
    try:
        event = save_operator_event(user["user_id"], payload.session_id, payload.event_type, payload.severity, payload.detail)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    return {"ok": True, "event": event}


@app.post("/api/profiles/{profile_id}/enroll")
async def enroll(profile_id: str, audio: UploadFile = File(...), user: dict = Depends(require_user), _: None = Depends(require_csrf)):
    profile_id = safe_uuid(profile_id)
    if not get_voice_profile(user["user_id"], profile_id):
        raise HTTPException(404, "Voice profile not found")

    raw = await audio.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Enrollment audio exceeds upload limit")
    try:
        y, sr = sf.read(io.BytesIO(raw), dtype="float32", always_2d=False)
        if np.ndim(y) > 1:
            y = np.mean(y, axis=1)
    except Exception as exc:
        raise HTTPException(400, "Could not decode enrollment audio") from exc
    try:
        emb = speaker_embedding(y, int(sr))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    try:
        save_enrollment(user["user_id"], profile_id, emb)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    return {"ok": True, "profile_id": profile_id, "embedding_dim": int(emb.size), "storage": "database"}


@app.websocket("/ws/analyze")
async def ws_analyze(ws: WebSocket):
    if PUBLIC_ORIGIN and ws.headers.get("origin", "").rstrip("/") != PUBLIC_ORIGIN:
        await ws.close(code=4403)
        return

    token = ws.cookies.get(AUTH_COOKIE)
    ip_hash = digest(websocket_ip(ws)) if BIND_SESSION_IP else None
    ua_hash = digest(ws.headers.get("user-agent", ""))
    user = get_user_by_session(digest(token), ip_hash, ua_hash) if token else None
    if not user:
        await ws.close(code=4401)
        return

    user_id = user["user_id"]
    await ws.accept()
    sample_rate = 16000
    profile_id: Optional[str] = None
    context = Context()
    session_id = f"vj_{uuid.uuid4().hex[:10]}"
    buffer = np.zeros(0, dtype=np.float32)
    window_s, hop_s = 3.0, 1.5
    next_at = int(window_s * sample_rate)
    create_call_session(session_id, user_id, None, sample_rate)
    await ws.send_json({"type": "session", "session_id": session_id})

    try:
        while True:
            msg = await ws.receive()
            if msg.get("text") is not None:
                data = json.loads(msg["text"])
                if data.get("type") == "config":
                    sample_rate = max(8000, min(int(data.get("sample_rate", 16000)), 96000))
                    requested_profile = safe_uuid(data.get("profile_id"))
                    if requested_profile and not get_voice_profile(user_id, requested_profile):
                        await ws.send_json({"type": "error", "detail": "Voice profile not found"})
                        requested_profile = None
                    profile_id = requested_profile
                    context = parse_context(data.get("context", {}))
                    buffer = np.zeros(0, dtype=np.float32)
                    next_at = int(window_s * sample_rate)
                    update_call_session(session_id, user_id, profile_id=profile_id, sample_rate=sample_rate)
                    await ws.send_json({"type": "configured", "sample_rate": sample_rate, "profile_id": profile_id})
                elif data.get("type") == "context":
                    context = parse_context(data.get("context", {}))
            elif msg.get("bytes") is not None:
                chunk = pcm16_to_float(msg["bytes"])
                if chunk.size == 0:
                    continue
                buffer = np.concatenate([buffer, chunk])
                while buffer.size >= next_at:
                    start = max(0, next_at - int(window_s * sample_rate))
                    analysis = analyze_window(buffer[start:next_at], sample_rate, user_id, profile_id, context)
                    if analysis:
                        analysis["type"] = "analysis"
                        analysis["session_id"] = session_id
                        save_analysis(session_id, user_id, analysis["risk"], context_dict(context))
                        await ws.send_json(analysis)
                    next_at += int(hop_s * sample_rate)

                if buffer.size > int(sample_rate * 20):
                    trim = int(sample_rate * 10)
                    buffer = buffer[trim:]
                    next_at -= trim
    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await ws.send_json({"type": "error", "detail": "Live analysis encountered an error"})
        except Exception:
            pass
    finally:
        close_call_session(session_id, user_id)


from .feature_router import build_feature_router

app.include_router(build_feature_router(require_user, require_csrf, digest))
