from __future__ import annotations

import json
import secrets
from contextlib import asynccontextmanager
from typing import Any

import numpy as np
from fastapi import Cookie, Depends, FastAPI, File, Header, HTTPException, Request, Response, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db
from .config import BASE_DIR, settings
from .detector import DetectorError, analyze, decode_audio_bytes, model_status
from .schemas import LoginIn, RegisterIn, TokenCreateIn
from .security import hash_password, hash_token, new_token, verify_password

STATIC = BASE_DIR / "static"
SESSION_COOKIE = "vajranakh_session"


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    db.purge_expired_sessions()
    yield


app = FastAPI(
    title="VAJRANAKH",
    version="2.0.0",
    description="Local-first AI voice-clone detection firewall",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {"id": user["id"], "email": user["email"], "display_name": user.get("display_name")}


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
    token = authorization.split(" ", 1)[1].strip()
    record = db.authenticate_api_token(hash_token(token))
    if not record:
        raise HTTPException(401, "Invalid API token")
    return record


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), payment=(), usb=(), microphone=(self)"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self' ws: wss:; media-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    )
    return response


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/about")
def about_page():
    return FileResponse(STATIC / "index.html")


@app.get("/integrations")
def integrations_page():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "product": "VAJRANAKH", "version": app.version, "detector": model_status()}


@app.get("/api/detector/status")
def detector_status():
    return model_status()


@app.post("/api/auth/register")
def register(payload: RegisterIn, response: Response):
    email = payload.email.lower()
    if db.get_user_by_email(email):
        raise HTTPException(409, "An account already exists for this email")
    user = db.create_user(email, hash_password(payload.password), payload.display_name)
    csrf = set_session(response, user["id"])
    db.audit(user["id"], "account_created")
    return {"user": public_user(user), "csrf_token": csrf}


@app.post("/api/auth/login")
def login(payload: LoginIn, response: Response):
    user = db.get_user_by_email(payload.email.lower())
    if not user or not verify_password(user["password_hash"], payload.password):
        raise HTTPException(401, "Invalid email or password")
    csrf = set_session(response, user["id"])
    db.audit(user["id"], "login")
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


async def _read_audio(file: UploadFile) -> bytes:
    data = await file.read(settings.max_audio_bytes + 1)
    if len(data) > settings.max_audio_bytes:
        raise HTTPException(413, "Audio file is too large")
    if not data:
        raise HTTPException(400, "Audio file is empty")
    return data


@app.post("/api/audio/analyze")
async def analyze_upload(file: UploadFile = File(...), user: dict[str, Any] = Depends(csrf_user)):
    try:
        samples, sample_rate = decode_audio_bytes(await _read_audio(file))
        result = analyze(samples, sample_rate, source="upload")
    except DetectorError as exc:
        raise HTTPException(422, str(exc)) from exc
    saved = db.save_analysis(user["user_id"], result)
    db.audit(user["user_id"], "audio_analyzed", {"verdict": result["verdict"], "source": "upload"})
    return {**result, "analysis_id": saved["id"]}


@app.get("/api/analyses")
def analyses(limit: int = 50, user: dict[str, Any] = Depends(session_user)):
    return db.list_analyses(user["user_id"], max(1, min(limit, 200)))


@app.get("/api/audit")
def audit_log(limit: int = 50, user: dict[str, Any] = Depends(session_user)):
    return db.list_audit(user["user_id"], max(1, min(limit, 200)))


@app.post("/api/integration/tokens")
def create_integration_token(payload: TokenCreateIn, user: dict[str, Any] = Depends(csrf_user)):
    raw = "vn_" + new_token(36)
    token_id = db.create_api_token(user["user_id"], hash_token(raw), payload.label)
    db.audit(user["user_id"], "api_token_created", {"label": payload.label})
    return {"id": token_id, "token": raw, "label": payload.label, "warning": "Copy this token now; it is not stored in plaintext."}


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
async def integration_detect(file: UploadFile = File(...), user: dict[str, Any] = Depends(bearer_user)):
    try:
        samples, sample_rate = decode_audio_bytes(await _read_audio(file))
        result = analyze(samples, sample_rate, source="api")
    except DetectorError as exc:
        raise HTTPException(422, str(exc)) from exc
    saved = db.save_analysis(user["user_id"], result)
    db.audit(user["user_id"], "api_audio_analyzed", {"verdict": result["verdict"]})
    return {**result, "analysis_id": saved["id"]}


async def websocket_session(websocket: WebSocket) -> dict[str, Any] | None:
    raw = websocket.cookies.get(SESSION_COOKIE)
    return db.get_session(hash_token(raw)) if raw else None


@app.websocket("/ws/live")
async def live_detection(websocket: WebSocket):
    session = await websocket_session(websocket)
    if not session:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    sample_rate = 48000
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
                        sample_rate = int(payload.get("sample_rate", sample_rate))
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
                        db.save_analysis(session["user_id"], result)
                        await websocket.send_json({"type": "result", **result})
                    except DetectorError as exc:
                        await websocket.send_json({"type": "error", "message": str(exc)})
    except WebSocketDisconnect:
        return
