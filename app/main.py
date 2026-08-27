from __future__ import annotations

import io
import json
import os
import time
import uuid
from contextlib import asynccontextmanager
from typing import Optional

import librosa
import numpy as np
import soundfile as sf
from fastapi import FastAPI, File, Form, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .audio import cosine_similarity, extract_features, speaker_embedding
from .database import (
    BASE,
    close_call_session,
    create_call_session,
    database_ok,
    delete_enrollment,
    init_database,
    list_enrollments,
    list_incidents,
    list_sessions,
    load_enrollment,
    migrate_legacy_enrollments,
    save_analysis,
    save_enrollment,
    save_operator_event,
    update_call_session,
)
from .model_adapter import AntiSpoofModel
from .risk import Context, fuse_risk

STATIC = BASE / "static"
MAX_UPLOAD_BYTES = int(os.getenv("MAX_ENROLLMENT_UPLOAD_BYTES", "10485760"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_database()
    migrate_legacy_enrollments()
    yield


app = FastAPI(title="VAJRANAKH Voice Trust Firewall", version="0.3.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
model = AntiSpoofModel()


class OperatorEventIn(BaseModel):
    session_id: Optional[str] = Field(default=None, max_length=40)
    event_type: str = Field(min_length=1, max_length=40)
    severity: str = Field(default="INFO", min_length=1, max_length=20)
    detail: str = Field(default="", max_length=2000)


def safe_profile_id(value: str) -> str:
    keep = "".join(c for c in value if c.isalnum() or c in "-_")[:64]
    if not keep:
        raise HTTPException(400, "Invalid profile id")
    return keep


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


def analyze_window(y: np.ndarray, sr: int, profile_id: Optional[str], context: Context):
    if y.size < int(sr * 0.8):
        return None
    y16 = librosa.resample(y, orig_sr=sr, target_sr=16000) if sr != 16000 else y
    f = extract_features(y16, 16000)
    model_result = model.predict(y16)

    spk_match = None
    if profile_id:
        enrolled = load_enrollment(profile_id)
        if enrolled is not None:
            try:
                current = speaker_embedding(y16, 16000)
                spk_match = cosine_similarity(enrolled, current)
            except ValueError:
                spk_match = None

    result = fuse_risk(f, context, model_result.score, spk_match, model_result.mode)
    return {
        "timestamp": time.time(),
        "risk": result.to_dict(),
        "audio": f.to_dict(),
        "model_detail": model_result.detail,
    }


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "microphone=(self)"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    db_ok = database_ok()
    return {
        "status": "ok" if db_ok else "degraded",
        "version": app.version,
        "product": "VAJRANAKH",
        "database": "ok" if db_ok else "unavailable",
        "anti_spoof_model": "configured" if model.available else "not_configured",
        "security_principle": "high-risk actions require independent verification",
    }


@app.get("/api/incidents")
def incidents(limit: int = 50):
    return {"items": list_incidents(max(1, min(limit, 200)))}


@app.get("/api/sessions")
def sessions(limit: int = 50):
    return {"items": list_sessions(max(1, min(limit, 200)))}


@app.get("/api/enrollments")
def enrollments(limit: int = 100):
    return {"items": list_enrollments(max(1, min(limit, 500)))}


@app.delete("/api/enrollments/{profile_id}")
def remove_enrollment(profile_id: str):
    profile_id = safe_profile_id(profile_id)
    if not delete_enrollment(profile_id):
        raise HTTPException(404, "Voice profile not found")
    return {"ok": True, "profile_id": profile_id}


@app.post("/api/events")
def operator_event(payload: OperatorEventIn):
    return {"ok": True, "event": save_operator_event(payload.session_id, payload.event_type, payload.severity, payload.detail)}


@app.post("/api/enroll")
async def enroll(audio: UploadFile = File(...), profile_id: str = Form(...)):
    profile_id = safe_profile_id(profile_id)
    raw = await audio.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Enrollment audio exceeds upload limit")
    try:
        y, sr = sf.read(io.BytesIO(raw), dtype="float32", always_2d=False)
        if np.ndim(y) > 1:
            y = np.mean(y, axis=1)
    except Exception as exc:
        raise HTTPException(400, f"Could not decode WAV: {exc}") from exc
    try:
        emb = speaker_embedding(y, int(sr))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    save_enrollment(profile_id, emb)
    return {"ok": True, "profile_id": profile_id, "embedding_dim": int(emb.size), "storage": "database"}


@app.websocket("/ws/analyze")
async def ws_analyze(ws: WebSocket):
    await ws.accept()
    sample_rate = 16000
    profile_id: Optional[str] = None
    context = Context()
    session_id = f"vj_{uuid.uuid4().hex[:10]}"
    buffer = np.zeros(0, dtype=np.float32)
    window_s = 3.0
    hop_s = 1.5
    next_at = int(window_s * sample_rate)
    create_call_session(session_id, None, sample_rate)

    await ws.send_json({"type": "session", "session_id": session_id})
    try:
        while True:
            msg = await ws.receive()
            if msg.get("text") is not None:
                data = json.loads(msg["text"])
                if data.get("type") == "config":
                    sample_rate = max(8000, min(int(data.get("sample_rate", 16000)), 96000))
                    profile_id = data.get("profile_id") or None
                    if profile_id:
                        profile_id = safe_profile_id(profile_id)
                    context = parse_context(data.get("context", {}))
                    buffer = np.zeros(0, dtype=np.float32)
                    next_at = int(window_s * sample_rate)
                    update_call_session(session_id, profile_id=profile_id, sample_rate=sample_rate)
                    await ws.send_json({"type": "configured", "sample_rate": sample_rate})
                elif data.get("type") == "context":
                    context = parse_context(data.get("context", {}))
            elif msg.get("bytes") is not None:
                chunk = pcm16_to_float(msg["bytes"])
                if chunk.size == 0:
                    continue
                buffer = np.concatenate([buffer, chunk])
                while buffer.size >= next_at:
                    start = max(0, next_at - int(window_s * sample_rate))
                    window = buffer[start:next_at]
                    analysis = analyze_window(window, sample_rate, profile_id, context)
                    if analysis:
                        analysis["type"] = "analysis"
                        analysis["session_id"] = session_id
                        save_analysis(session_id, analysis["risk"], context_dict(context))
                        await ws.send_json(analysis)
                    next_at += int(hop_s * sample_rate)

                if buffer.size > int(sample_rate * 20):
                    trim = int(sample_rate * 10)
                    buffer = buffer[trim:]
                    next_at -= trim
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        try:
            await ws.send_json({"type": "error", "detail": str(exc)})
        except Exception:
            pass
    finally:
        close_call_session(session_id)
