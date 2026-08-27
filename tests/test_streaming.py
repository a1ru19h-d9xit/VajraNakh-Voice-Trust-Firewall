import io
import json

import numpy as np
import soundfile as sf
from fastapi.testclient import TestClient

import app.main as main
from app.main import app


def _speech_like(sr=16000, seconds=3):
    t = np.arange(sr * seconds) / sr
    rng = np.random.default_rng(2026)
    y = 0.18*np.sin(2*np.pi*145*t)+0.07*np.sin(2*np.pi*290*t)+0.03*np.sin(2*np.pi*435*t)
    y *= 0.65 + 0.35 * np.sin(2*np.pi*3.1*t) ** 2
    y += 0.004 * rng.standard_normal(t.shape)
    return np.clip(y, -0.9, 0.9).astype("float32")


def test_health_auth_database_enrollment_and_streaming_policy_path(monkeypatch):
    monkeypatch.setattr(main, "COOKIE_SECURE", False)
    monkeypatch.setattr(main, "AUTH_ALLOWED_EMAILS", {"security-test@example.com"})
    monkeypatch.setattr(main, "AUTH_ALLOWED_DOMAINS", set())
    monkeypatch.setattr(main.secrets, "randbelow", lambda _: 123456)
    monkeypatch.setattr(main, "send_otp_email", lambda email, code: None)

    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["product"] == "VAJRANAKH"
        assert health.json()["version"] == "0.5.0"
        assert "database" not in health.json()

        assert client.get("/api/incidents").status_code == 401
        assert client.get("/api/security/status").status_code == 401

        denied = client.post("/api/auth/request-otp", json={"email": "unknown@example.com"})
        assert denied.status_code == 200
        denied_verify = client.post("/api/auth/verify-otp", json={"email": "unknown@example.com", "code": "123456"})
        assert denied_verify.status_code == 401

        email = "security-test@example.com"
        requested = client.post("/api/auth/request-otp", json={"email": email})
        assert requested.status_code == 200
        verified = client.post("/api/auth/verify-otp", json={"email": email, "code": "123456"})
        assert verified.status_code == 200
        assert client.get("/api/auth/me").status_code == 200

        security = client.get("/api/security/status")
        assert security.status_code == 200
        assert security.json()["database"] == "ok"
        assert security.json()["auth"] == "otp"
        assert security.json()["auth_policy"] == "allowlist"

        csrf = client.cookies.get("vajranakh_csrf")
        headers = {"X-CSRF-Token": csrf}

        sr = 16000
        y = _speech_like(sr, 3)
        wav = io.BytesIO()
        sf.write(wav, y, sr, format="WAV")
        profile_id = "pytest_exec"

        no_csrf = client.post(
            "/api/enroll",
            files={"audio": ("enroll.wav", wav.getvalue(), "audio/wav")},
            data={"profile_id": profile_id},
        )
        assert no_csrf.status_code == 403

        enrolled = client.post(
            "/api/enroll",
            files={"audio": ("enroll.wav", wav.getvalue(), "audio/wav")},
            data={"profile_id": profile_id},
            headers=headers,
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

        incidents = client.get("/api/incidents").json()["items"]
        assert any(x["session_id"] == session["session_id"] for x in incidents)

        event = client.post(
            "/api/events",
            headers=headers,
            json={"session_id": session["session_id"], "event_type":"PAUSE_ACTION", "severity":"CRITICAL", "detail":"test"},
        )
        assert event.status_code == 200

        deleted = client.delete(f"/api/enrollments/{profile_id}", headers=headers)
        assert deleted.status_code == 200

        logout = client.post("/api/auth/logout", headers=headers)
        assert logout.status_code == 200
        assert client.get("/api/auth/me").status_code == 401
