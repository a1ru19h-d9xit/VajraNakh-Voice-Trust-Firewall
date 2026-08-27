import io
import json

import numpy as np
import soundfile as sf
from fastapi.testclient import TestClient

from app.main import app


def _speech_like(sr=16000, seconds=3):
    t = np.arange(sr * seconds) / sr
    rng = np.random.default_rng(2026)
    y = 0.18*np.sin(2*np.pi*145*t)+0.07*np.sin(2*np.pi*290*t)+0.03*np.sin(2*np.pi*435*t)
    y *= 0.65 + 0.35 * np.sin(2*np.pi*3.1*t) ** 2
    y += 0.004 * rng.standard_normal(t.shape)
    return np.clip(y, -0.9, 0.9).astype("float32")


def test_health_database_enrollment_and_streaming_policy_path():
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["database"] == "ok"
        assert health.json()["product"] == "VAJRANAKH"

        sr = 16000
        y = _speech_like(sr, 3)
        wav = io.BytesIO()
        sf.write(wav, y, sr, format="WAV")
        profile_id = "pytest_exec"

        enrolled = client.post(
            "/api/enroll",
            files={"audio": ("enroll.wav", wav.getvalue(), "audio/wav")},
            data={"profile_id": profile_id},
        )
        assert enrolled.status_code == 200
        assert enrolled.json()["storage"] == "database"
        assert any(x["profile_id"] == profile_id for x in client.get("/api/enrollments").json()["items"])

        pcm = (y * 32767).astype("<i2").tobytes()
        with client.websocket_connect("/ws/analyze") as ws:
            session = ws.receive_json()
            assert session["type"] == "session"
            assert session["session_id"].startswith("vj_")
            ws.send_text(json.dumps({
                "type":"config","sample_rate":sr,"profile_id":profile_id,
                "context":{"transaction_amount":25_000_000,"new_beneficiary":True,"privileged_action":True,"unknown_device":True,"caller_known":False,"urgency_language":True}
            }))
            assert ws.receive_json()["type"] == "configured"
            bytes_per_half_second = (sr // 2) * 2
            for i in range(0, len(pcm), bytes_per_half_second):
                ws.send_bytes(pcm[i:i+bytes_per_half_second])
            analysis = ws.receive_json()
            assert analysis["type"] == "analysis"
            assert analysis["risk"]["overall_risk"] >= 60
            assert analysis["risk"]["classification"] in {"HIGH", "CRITICAL"}
            assert analysis["risk"]["recommended_action"] != "CONTINUE"

        incidents = client.get("/api/incidents").json()["items"]
        assert any(x["session_id"] == session["session_id"] for x in incidents)
        sessions = client.get("/api/sessions").json()["items"]
        saved = next(x for x in sessions if x["session_id"] == session["session_id"])
        assert saved["status"] == "ENDED"

        event = client.post("/api/events", json={"session_id": session["session_id"], "event_type":"PAUSE_ACTION", "severity":"CRITICAL", "detail":"test"})
        assert event.status_code == 200
        assert event.json()["ok"] is True

        deleted = client.delete(f"/api/enrollments/{profile_id}")
        assert deleted.status_code == 200
