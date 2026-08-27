from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Optional

import librosa
import numpy as np
from fastapi import FastAPI, File, Form, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .audio import cosine_similarity, extract_features, speaker_embedding
from .model_adapter import AntiSpoofModel
from .risk import Context, fuse_risk

BASE = Path(__file__).resolve().parent.parent
STATIC = BASE / "static"
ENROLLMENTS = BASE / "data" / "enrollments"
ENROLLMENTS.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="VoxTrust Voice Firewall MVP", version="0.2.0")
app.mount("/static", StaticFiles(directory=STATIC), name="static")
model = AntiSpoofModel()


def safe_profile_id(value: str) -> str:
    keep = "".join(c for c in value if c.isalnum() or c in "-_" )[:64]
    if not keep:
        raise HTTPException(400, "Invalid profile id")
    return keep


def load_enrollment(profile_id: str) -> Optional[np.ndarray]:
    p = ENROLLMENTS / f"{safe_profile_id(profile_id)}.npy"
    if p.exists():
        return np.load(p)
    return None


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


def analyze_window(y: np.ndarray, sr: int, profile_id: Optional[str], context: Context):
    if y.size < int(sr * 0.8):
        return None
    if sr != 16000:
        y16 = librosa.resample(y, orig_sr=sr, target_sr=16000)
    else:
        y16 = y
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

    result = fuse_risk(
        f,
        context,
        model_result.score,
        spk_match,
        model_result.mode,
    )
    return {
        "timestamp": time.time(),
        "risk": result.to_dict(),
        "audio": f.to_dict(),
        "model_detail": model_result.detail,
    }


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "version": app.version,
        "anti_spoof_model": "configured" if model.available else "not_configured",
        "security_principle": "high-risk actions require independent verification",
    }


@app.post("/api/enroll")
async def enroll(
    audio: UploadFile = File(...),
    profile_id: str = Form(...),
):
    profile_id = safe_profile_id(profile_id)
    raw = await audio.read()
    import io
    import soundfile as sf
    try:
        y, sr = sf.read(io.BytesIO(raw), dtype="float32", always_2d=False)
        if np.ndim(y) > 1:
            y = np.mean(y, axis=1)
    except Exception as e:
        raise HTTPException(400, f"Could not decode WAV: {e}")
    try:
        emb = speaker_embedding(y, int(sr))
    except ValueError as e:
        raise HTTPException(400, str(e))
    np.save(ENROLLMENTS / f"{profile_id}.npy", emb)
    return {"ok": True, "profile_id": profile_id, "embedding_dim": int(emb.size)}


@app.websocket("/ws/analyze")
async def ws_analyze(ws: WebSocket):
    await ws.accept()
    sample_rate = 16000
    profile_id: Optional[str] = None
    context = Context()
    session_id = f"vt_{uuid.uuid4().hex[:10]}"
    buffer = np.zeros(0, dtype=np.float32)
    window_s = 3.0
    hop_s = 1.5
    next_at = int(window_s * sample_rate)

    await ws.send_json({"type": "session", "session_id": session_id})
    try:
        while True:
            msg = await ws.receive()
            if msg.get("text") is not None:
                data = json.loads(msg["text"])
                if data.get("type") == "config":
                    sample_rate = int(data.get("sample_rate", 16000))
                    sample_rate = max(8000, min(sample_rate, 96000))
                    profile_id = data.get("profile_id") or None
                    if profile_id:
                        profile_id = safe_profile_id(profile_id)
                    context = parse_context(data.get("context", {}))
                    buffer = np.zeros(0, dtype=np.float32)
                    next_at = int(window_s * sample_rate)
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
                        await ws.send_json(analysis)
                    next_at += int(hop_s * sample_rate)

                # Bound memory to ~15 seconds while maintaining index consistency.
                if buffer.size > int(sample_rate * 20):
                    trim = int(sample_rate * 10)
                    buffer = buffer[trim:]
                    next_at -= trim
    except WebSocketDisconnect:
        return
    except Exception as e:
        try:
            await ws.send_json({"type": "error", "detail": str(e)})
        except Exception:
            pass
