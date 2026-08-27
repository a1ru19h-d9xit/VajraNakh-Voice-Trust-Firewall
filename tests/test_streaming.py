import io
import json

import numpy as np
import soundfile as sf
from fastapi.testclient import TestClient

import app.main as main
from app.main import app


def _speech_like(sr=16000, seconds=3, seed=2026, f0=145):
    t = np.arange(sr * seconds) / sr
    rng = np.random.default_rng(seed)
    y = 0.18 * np.sin(2 * np.pi * f0 * t)
    y += 0.07 * np.sin(2 * np.pi * f0 * 2 * t)
    y += 0.03 * np.sin(2 * np.pi * f0 * 3 * t)
    y *= 0.65 + 0.35 * np.sin(2 * np.pi * 3.1 * t) ** 2
    y += 0.004 * rng.standard_normal(t.shape)
    return np.clip(y, -0.9, 0.9).astype("float32")


def _login(client, monkeypatch, email, code=123456):
    monkeypatch.setattr(main, "COOKIE_SECURE", False)
    monkeypatch.setattr(main, "REGISTRATION_MODE", "public")
    monkeypatch.setattr(main.secrets, "randbelow", lambda _: code)
    monkeypatch.setattr(main, "send_otp_email", lambda address, otp: None)
    requested = client.post("/api/auth/request-otp", json={"email": email})
    assert requested.status_code == 200
    verified = client.post("/api/auth/verify-otp", json={"email": email, "code": f"{code:06d}"})
    assert verified.status_code == 200
    csrf = client.cookies.get("vajranakh_csrf")
    assert csrf
    return {"X-CSRF-Token": csrf}


def _wav_bytes(y, sr=16000):
    wav = io.BytesIO()
    sf.write(wav, y, sr, format="WAV")
    return wav.getvalue()


def test_health_public_registration_profiles_and_streaming(monkeypatch):
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["product"] == "VAJRANAKH"
        assert health.json()["version"] == "0.7.0"
        assert "database" not in health.json()

        assert client.get("/api/profiles").status_code == 401
        assert client.get("/api/incidents").status_code == 401
        assert client.get("/api/security/status").status_code == 401
        assert client.get("/api/security/overview").status_code == 401

        headers = _login(client, monkeypatch, "security-test@example.com")
        me = client.get("/api/auth/me")
        assert me.status_code == 200
        assert me.json()["user"]["email"] == "security-test@example.com"

        account = client.patch(
            "/api/account",
            headers={**headers, "Content-Type": "application/json"},
            json={"display_name": "Security Test"},
        )
        assert account.status_code == 200
        assert account.json()["user"]["display_name"] == "Security Test"

        no_csrf = client.post("/api/profiles", json={"name": "Executive approval"})
        assert no_csrf.status_code == 403

        created = client.post(
            "/api/profiles",
            headers={**headers, "Content-Type": "application/json"},
            json={"name": "Executive approval"},
        )
        assert created.status_code == 200
        profile = created.json()["profile"]
        profile_id = profile["id"]
        assert profile["enrolled"] is False
        assert any(item["id"] == profile_id for item in client.get("/api/profiles").json()["items"])

        y = _speech_like()
        no_enroll_csrf = client.post(
            f"/api/profiles/{profile_id}/enroll",
            files={"audio": ("enroll.wav", _wav_bytes(y), "audio/wav")},
        )
        assert no_enroll_csrf.status_code == 403

        enrolled = client.post(
            f"/api/profiles/{profile_id}/enroll",
            files={"audio": ("enroll.wav", _wav_bytes(y), "audio/wav")},
            headers=headers,
        )
        assert enrolled.status_code == 200
        assert enrolled.json()["storage"] == "database"
        profiles = client.get("/api/profiles").json()["items"]
        assert next(item for item in profiles if item["id"] == profile_id)["enrolled"] is True

        pcm = (y * 32767).astype("<i2").tobytes()
        with client.websocket_connect("/ws/analyze") as ws:
            session = ws.receive_json()
            assert session["type"] == "session"
            assert session["session_id"].startswith("vj_")
            ws.send_text(json.dumps({
                "type": "config",
                "sample_rate": 16000,
                "profile_id": profile_id,
                "context": {
                    "transaction_amount": 25_000_000,
                    "new_beneficiary": True,
                    "privileged_action": True,
                    "unknown_device": True,
                    "caller_known": False,
                    "urgency_language": True,
                },
            }))
            configured = ws.receive_json()
            assert configured["type"] == "configured"
            assert configured["profile_id"] == profile_id
            bytes_per_half_second = (16000 // 2) * 2
            for i in range(0, len(pcm), bytes_per_half_second):
                ws.send_bytes(pcm[i:i + bytes_per_half_second])
            analysis = ws.receive_json()
            assert analysis["type"] == "analysis"
            assert analysis["risk"]["overall_risk"] >= 60
            assert analysis["risk"]["classification"] in {"HIGH", "CRITICAL"}

        incidents = client.get("/api/incidents").json()["items"]
        assert any(item["session_id"] == session["session_id"] for item in incidents)

        event = client.post(
            "/api/events",
            headers={**headers, "Content-Type": "application/json"},
            json={
                "session_id": session["session_id"],
                "event_type": "PAUSE_ACTION",
                "severity": "CRITICAL",
                "detail": "test",
            },
        )
        assert event.status_code == 200

        logout = client.post("/api/auth/logout", headers=headers)
        assert logout.status_code == 200
        assert client.get("/api/auth/me").status_code == 401


def test_users_cannot_access_each_others_profiles_or_incidents(monkeypatch):
    with TestClient(app) as alice:
        alice_headers = _login(alice, monkeypatch, "alice-isolation@example.com", 111111)
        created = alice.post(
            "/api/profiles",
            headers={**alice_headers, "Content-Type": "application/json"},
            json={"name": "Alice private voice"},
        )
        assert created.status_code == 200
        alice_profile = created.json()["profile"]["id"]
        y = _speech_like(seed=1, f0=155)
        enrolled = alice.post(
            f"/api/profiles/{alice_profile}/enroll",
            files={"audio": ("alice.wav", _wav_bytes(y), "audio/wav")},
            headers=alice_headers,
        )
        assert enrolled.status_code == 200

        with TestClient(app) as bob:
            bob_headers = _login(bob, monkeypatch, "bob-isolation@example.com", 222222)
            bob_profiles = bob.get("/api/profiles").json()["items"]
            assert all(item["id"] != alice_profile for item in bob_profiles)

            cannot_enroll = bob.post(
                f"/api/profiles/{alice_profile}/enroll",
                files={"audio": ("bob.wav", _wav_bytes(_speech_like(seed=2, f0=220)), "audio/wav")},
                headers=bob_headers,
            )
            assert cannot_enroll.status_code == 404

            cannot_delete = bob.delete(f"/api/profiles/{alice_profile}", headers=bob_headers)
            assert cannot_delete.status_code == 404
            assert bob.get("/api/incidents").json()["items"] == []

        assert any(item["id"] == alice_profile for item in alice.get("/api/profiles").json()["items"])
        deleted = alice.delete(f"/api/profiles/{alice_profile}", headers=alice_headers)
        assert deleted.status_code == 200
