from __future__ import annotations

import json
import secrets
import smtplib
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlparse

import numpy as np
from fastapi import (
    Cookie,
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    Response,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import db, oauth
from .config import BASE_DIR, settings
from .detector import DetectorError, analyze, decode_audio_bytes, model_status
from .schemas import (
    CallEndIn,
    CallStartIn,
    ChangePasswordIn,
    DeleteAccountIn,
    FeedbackIn,
    ForgotPasswordIn,
    LoginIn,
    ProfileIn,
    RegisterIn,
    ResetPasswordIn,
    TokenCreateIn,
)
from .security import hash_password, hash_token, new_token, password_needs_rehash, verify_password

STATIC = BASE_DIR / "static"
SESSION_COOKIE = "vajranakh_session"
_rate_windows: dict[str, deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    db.purge_expired()
    yield


app = FastAPI(
    title="VAJRANAKH",
    version="3.0.0",
    description="Local-first voice deepfake risk detector",
    lifespan=lifespan,
    docs_url="/api/docs" if settings.is_development else None,
    redoc_url=None,
)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


def _limit(request: Request, bucket: str, allowance: int) -> None:
    client = request.client.host if request.client else "unknown"
    key = f"{bucket}:{client}"
    now = time.monotonic()
    queue = _rate_windows[key]
    while queue and now - queue[0] > 60:
        queue.popleft()
    if len(queue) >= allowance:
        raise HTTPException(429, "Too many requests. Try again shortly.")
    queue.append(now)


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user["id"],
        "email": user["email"],
        "display_name": user["display_name"],
        "auth_provider": user.get("auth_provider", "local"),
        "email_verified": bool(user.get("email_verified", 0)),
    }


def set_session(response: Response, user_id: str) -> str:
    raw = new_token(40)
    csrf = new_token(24)
    db.create_session(user_id, hash_token(raw), csrf, settings.session_ttl_hours)
    response.set_cookie(
        SESSION_COOKIE,
        raw,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return csrf


def session_user(vajranakh_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    if not vajranakh_session:
        raise HTTPException(401, "Authentication required")
    session = db.get_session(hash_token(vajranakh_session))
    if not session:
        raise HTTPException(401, "Session expired")
    return session


def csrf_user(
    user: dict[str, Any] = Depends(session_user),
    x_csrf_token: str | None = Header(default=None),
) -> dict[str, Any]:
    if not x_csrf_token or not secrets.compare_digest(x_csrf_token, user["csrf_token"]):
        raise HTTPException(403, "CSRF validation failed")
    return user


def bearer_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Bearer token required")
    raw = authorization.split(" ", 1)[1].strip()
    record = db.authenticate_api_token(hash_token(raw))
    if not record:
        raise HTTPException(401, "Invalid API token")
    return record


def _send_reset_email(email: str, reset_url: str) -> bool:
    if not settings.smtp_host or not settings.smtp_from:
        return False
    message = EmailMessage()
    message["Subject"] = "Reset your VAJRANAKH password"
    message["From"] = settings.smtp_from
    message["To"] = email
    message.set_content(
        "A password reset was requested for your VAJRANAKH account.\n\n"
        f"Open this link within 20 minutes:\n{reset_url}\n\n"
        "If you did not request this, you can ignore this email."
    )
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_username:
            smtp.login(settings.smtp_username, settings.smtp_password)
        smtp.send_message(message)
    return True


def _origin_allowed(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    host = websocket.headers.get("host")
    if not origin or not host:
        return False
    try:
        return urlparse(origin).netloc.lower() == host.lower()
    except Exception:
        return False


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), payment=(), usb=(), microphone=(self), display-capture=(self)"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self' ws: wss:; media-src 'self' blob:; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://appleid.apple.com"
    )
    return response


def _page(name: str) -> FileResponse:
    return FileResponse(STATIC / name)


@app.get("/")
def home():
    return _page("index.html")


@app.get("/about")
def about():
    return _page("about.html")


@app.get("/privacy")
def privacy():
    return _page("privacy.html")


@app.get("/login")
def login_page():
    return _page("login.html")


@app.get("/signup")
def signup_page():
    return _page("signup.html")


@app.get("/forgot-password")
def forgot_page():
    return _page("forgot.html")


@app.get("/reset-password")
def reset_page():
    return _page("reset.html")


@app.get("/app")
def app_page():
    return _page("app.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "product": "VAJRANAKH", "version": app.version, "detector": model_status()}


@app.get("/api/config")
def config():
    return {
        "version": app.version,
        "environment": settings.app_env,
        "oauth": oauth.status(),
        "detector": model_status(),
        "privacy": {
            "raw_audio_retained": False,
            "default_analysis_retention_days": settings.default_retention_days,
        },
    }


@app.post("/api/auth/register")
def register(payload: RegisterIn, response: Response, request: Request):
    _limit(request, "auth", settings.auth_rate_limit_per_minute)
    email = payload.email.lower()
    if db.get_user_by_email(email):
        raise HTTPException(409, "An account already exists for this email")
    user = db.create_user(email, hash_password(payload.password), payload.display_name, provider="local")
    csrf = set_session(response, user["id"])
    db.audit(user["id"], "account_created", {"provider": "local", "privacy_acknowledged": True})
    return {"user": public_user(user), "csrf_token": csrf}


@app.post("/api/auth/login")
def login(payload: LoginIn, response: Response, request: Request):
    _limit(request, "auth", settings.auth_rate_limit_per_minute)
    user = db.get_user_by_email(payload.email.lower())
    if not user or not verify_password(user.get("password_hash"), payload.password):
        raise HTTPException(401, "Invalid email or password")
    if password_needs_rehash(user.get("password_hash")):
        db.update_password(user["id"], hash_password(payload.password))
    csrf = set_session(response, user["id"])
    db.audit(user["id"], "login", {"provider": "local"})
    return {"user": public_user(user), "csrf_token": csrf}


@app.post("/api/auth/logout")
def logout(
    response: Response,
    user: dict[str, Any] = Depends(csrf_user),
    vajranakh_session: str | None = Cookie(default=None),
):
    if vajranakh_session:
        db.revoke_session(hash_token(vajranakh_session))
    response.delete_cookie(SESSION_COOKIE, path="/")
    db.audit(user["user_id"], "logout")
    return {"ok": True}


@app.get("/api/auth/me")
def me(user: dict[str, Any] = Depends(session_user)):
    account = db.get_user_by_id(user["user_id"])
    if not account:
        raise HTTPException(401, "Account not found")
    return {"user": public_user(account), "csrf_token": user["csrf_token"]}


@app.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotPasswordIn, request: Request):
    _limit(request, "auth", settings.auth_rate_limit_per_minute)
    result: dict[str, Any] = {"ok": True, "message": "If that account exists, password reset instructions are available."}
    user = db.get_user_by_email(payload.email.lower())
    if not user:
        return result
    raw = new_token(48)
    db.create_password_reset(user["id"], hash_token(raw))
    reset_url = f"{settings.app_origin}/reset-password?token={raw}"
    sent = False
    try:
        sent = _send_reset_email(user["email"], reset_url)
    except Exception:
        sent = False
    if settings.is_development and settings.dev_show_reset_link and not sent:
        result["dev_reset_url"] = reset_url
    db.audit(user["id"], "password_reset_requested", {"email_sent": sent})
    return result


@app.post("/api/auth/reset-password")
def reset_password(payload: ResetPasswordIn, request: Request):
    _limit(request, "auth", settings.auth_rate_limit_per_minute)
    record = db.consume_password_reset(hash_token(payload.token))
    if not record:
        raise HTTPException(400, "Reset token is invalid or expired")
    db.update_password(record["user_id"], hash_password(payload.new_password))
    db.revoke_user_sessions(record["user_id"])
    db.audit(record["user_id"], "password_reset_completed")
    return {"ok": True}


@app.post("/api/auth/change-password")
def change_password(payload: ChangePasswordIn, user: dict[str, Any] = Depends(csrf_user)):
    account = db.get_user_by_id(user["user_id"])
    if not account or not verify_password(account.get("password_hash"), payload.current_password):
        raise HTTPException(400, "Current password is incorrect")
    if verify_password(account.get("password_hash"), payload.new_password):
        raise HTTPException(400, "New password must be different")
    db.update_password(account["id"], hash_password(payload.new_password))
    db.revoke_user_sessions(account["id"])
    db.audit(account["id"], "password_changed")
    return {"ok": True, "reauthenticate": True}


@app.get("/auth/{provider_name}/start")
def oauth_start(provider_name: str):
    if provider_name not in {"google", "microsoft", "apple"}:
        raise HTTPException(404, "Unknown identity provider")
    if not oauth.provider(provider_name):
        return RedirectResponse(f"/login?error={provider_name}_not_configured", status_code=303)
    raw_state = new_token(32)
    nonce = new_token(24)
    db.create_oauth_state(provider_name, hash_token(raw_state), nonce)
    callback = f"{settings.app_origin}/auth/{provider_name}/callback"
    try:
        return RedirectResponse(oauth.authorize_url(provider_name, raw_state, nonce, callback), status_code=303)
    except oauth.OAuthError:
        return RedirectResponse("/login?error=oauth_configuration", status_code=303)


async def _finish_oauth(provider_name: str, code: str | None, state: str | None, response: Response) -> Response:
    if not code or not state:
        return RedirectResponse("/login?error=oauth_cancelled", status_code=303)
    saved = db.consume_oauth_state(hash_token(state), provider_name)
    if not saved:
        return RedirectResponse("/login?error=oauth_state", status_code=303)
    callback = f"{settings.app_origin}/auth/{provider_name}/callback"
    try:
        identity = await oauth.exchange_code(provider_name, code, callback, saved["nonce"])
    except oauth.OAuthError:
        return RedirectResponse("/login?error=oauth_failed", status_code=303)
    user = db.upsert_social_user(identity["email"], identity["display_name"], provider_name)
    redirect = RedirectResponse("/app", status_code=303)
    set_session(redirect, user["id"])
    db.audit(user["id"], "login", {"provider": provider_name})
    return redirect


@app.get("/auth/{provider_name}/callback")
async def oauth_callback_get(provider_name: str, code: str | None = None, state: str | None = None):
    return await _finish_oauth(provider_name, code, state, Response())


@app.post("/auth/{provider_name}/callback")
async def oauth_callback_post(provider_name: str, code: str | None = Form(default=None), state: str | None = Form(default=None)):
    return await _finish_oauth(provider_name, code, state, Response())


@app.get("/api/profile")
def profile(user: dict[str, Any] = Depends(session_user)):
    return db.get_profile(user["user_id"])


@app.put("/api/profile")
def update_profile(payload: ProfileIn, user: dict[str, Any] = Depends(csrf_user)):
    updated = db.update_profile(user["user_id"], payload.model_dump())
    db.audit(user["user_id"], "profile_updated")
    return updated


async def _read_audio(file: UploadFile) -> bytes:
    data = await file.read(settings.max_audio_bytes + 1)
    if len(data) > settings.max_audio_bytes:
        raise HTTPException(413, "Audio file is too large")
    if not data:
        raise HTTPException(400, "Audio file is empty")
    return data


@app.post("/api/audio/analyze")
async def analyze_upload(
    file: UploadFile = File(...),
    call_id: str | None = Form(default=None),
    user: dict[str, Any] = Depends(csrf_user),
):
    try:
        samples, sample_rate = decode_audio_bytes(await _read_audio(file))
        result = analyze(samples, sample_rate, source="upload")
        saved = db.save_analysis(user["user_id"], result, call_id=call_id)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except DetectorError as exc:
        raise HTTPException(422, str(exc)) from exc
    db.audit(user["user_id"], "audio_analyzed", {"verdict": result["verdict"], "source": "upload"})
    return {**result, "analysis_id": saved["id"]}


@app.get("/api/analyses")
def analyses(limit: int = 50, user: dict[str, Any] = Depends(session_user)):
    db.purge_expired()
    return db.list_analyses(user["user_id"], max(1, min(limit, 200)))


@app.delete("/api/analyses")
def clear_analysis_history(user: dict[str, Any] = Depends(csrf_user)):
    removed = db.clear_analyses(user["user_id"])
    db.audit(user["user_id"], "analysis_history_cleared", {"removed": removed})
    return {"ok": True, "removed": removed}


@app.post("/api/calls")
def start_call(payload: CallStartIn, user: dict[str, Any] = Depends(csrf_user)):
    call = db.create_call(user["user_id"], payload.channel, payload.label)
    db.audit(user["user_id"], "call_started", {"call_id": call["id"], "channel": payload.channel})
    return call


@app.get("/api/calls")
def calls(limit: int = 50, user: dict[str, Any] = Depends(session_user)):
    return db.list_calls(user["user_id"], max(1, min(limit, 200)))


@app.post("/api/calls/{call_id}/end")
def finish_call(call_id: str, payload: CallEndIn, user: dict[str, Any] = Depends(csrf_user)):
    call = db.end_call(user["user_id"], call_id, payload.final_note)
    if not call:
        raise HTTPException(404, "Call not found")
    db.audit(user["user_id"], "call_ended", {"call_id": call_id, "final_verdict": call.get("final_verdict")})
    return call


@app.post("/api/calls/{call_id}/feedback")
def submit_feedback(call_id: str, payload: FeedbackIn, user: dict[str, Any] = Depends(csrf_user)):
    try:
        feedback = db.save_feedback(user["user_id"], call_id, payload.model_dump())
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    db.audit(user["user_id"], "call_feedback_submitted", {"call_id": call_id, "outcome": payload.outcome})
    return feedback


@app.get("/api/audit")
def audit_log(limit: int = 50, user: dict[str, Any] = Depends(session_user)):
    return db.list_audit(user["user_id"], max(1, min(limit, 200)))


@app.get("/api/privacy/export")
def export_data(user: dict[str, Any] = Depends(session_user)):
    payload = db.export_user_data(user["user_id"])
    return JSONResponse(
        payload,
        headers={"Content-Disposition": 'attachment; filename="vajranakh-export.json"'},
    )


@app.delete("/api/privacy/account")
def delete_account(payload: DeleteAccountIn, response: Response, user: dict[str, Any] = Depends(csrf_user)):
    account = db.get_user_by_id(user["user_id"])
    if not account:
        raise HTTPException(404, "Account not found")
    if account.get("password_hash") and (not payload.password or not verify_password(account["password_hash"], payload.password)):
        raise HTTPException(400, "Password confirmation is required")
    db.audit(account["id"], "account_deleted")
    db.delete_user(account["id"])
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.post("/api/integration/tokens")
def create_integration_token(payload: TokenCreateIn, user: dict[str, Any] = Depends(csrf_user)):
    raw = "vn_" + new_token(36)
    token_id = db.create_api_token(user["user_id"], hash_token(raw), payload.label)
    db.audit(user["user_id"], "api_token_created", {"label": payload.label})
    return {"id": token_id, "token": raw, "label": payload.label, "warning": "Copy this token now; plaintext is not stored."}


@app.get("/api/integration/tokens")
def list_integration_tokens(user: dict[str, Any] = Depends(session_user)):
    return db.list_api_tokens(user["user_id"])


@app.delete("/api/integration/tokens/{token_id}")
def delete_integration_token(token_id: str, user: dict[str, Any] = Depends(csrf_user)):
    if not db.revoke_api_token(user["user_id"], token_id):
        raise HTTPException(404, "Token not found")
    db.audit(user["user_id"], "api_token_revoked", {"token_id": token_id})
    return {"ok": True}


@app.post("/api/v1/detect")
async def integration_detect(
    file: UploadFile = File(...),
    call_id: str | None = Form(default=None),
    user: dict[str, Any] = Depends(bearer_user),
):
    try:
        samples, sample_rate = decode_audio_bytes(await _read_audio(file))
        result = analyze(samples, sample_rate, source="api")
        saved = db.save_analysis(user["user_id"], result, call_id=call_id)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except DetectorError as exc:
        raise HTTPException(422, str(exc)) from exc
    db.audit(user["user_id"], "api_audio_analyzed", {"verdict": result["verdict"]})
    return {**result, "analysis_id": saved["id"]}


@app.websocket("/ws/live")
async def live_detection(websocket: WebSocket):
    if not _origin_allowed(websocket):
        await websocket.close(code=4403)
        return
    raw = websocket.cookies.get(SESSION_COOKIE)
    session = db.get_session(hash_token(raw)) if raw else None
    if not session:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    sample_rate = 48000
    call_id: str | None = None
    buffer = np.empty(0, dtype=np.float32)
    try:
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                return
            if message.get("text"):
                try:
                    payload = json.loads(message["text"])
                    if payload.get("type") == "config":
                        sample_rate = max(8000, min(int(payload.get("sample_rate", sample_rate)), 192000))
                        requested_call = payload.get("call_id")
                        if requested_call:
                            if not db.get_call(session["user_id"], requested_call):
                                await websocket.send_json({"type": "error", "message": "Call session not found"})
                                continue
                            call_id = requested_call
                except Exception:
                    await websocket.send_json({"type": "error", "message": "Invalid live configuration"})
            elif message.get("bytes"):
                chunk = np.frombuffer(message["bytes"], dtype="<f4")
                if chunk.size:
                    buffer = np.concatenate((buffer, chunk))
                target = max(sample_rate * 4, sample_rate)
                if buffer.size >= target:
                    window, buffer = buffer[:target], buffer[target:]
                    try:
                        result = analyze(window, sample_rate, source="live")
                        saved = db.save_analysis(session["user_id"], result, call_id=call_id)
                        await websocket.send_json({"type": "result", "analysis_id": saved["id"], **result})
                    except (DetectorError, KeyError) as exc:
                        await websocket.send_json({"type": "error", "message": str(exc)})
    except WebSocketDisconnect:
        return
