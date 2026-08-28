from __future__ import annotations

import importlib
import os
from pathlib import Path

from fastapi.testclient import TestClient


def make_client(tmp_path: Path):
    os.environ["VAJRANAKH_DB_PATH"] = str(tmp_path / "test.db")
    os.environ["APP_ORIGIN"] = "http://127.0.0.1:8000"
    os.environ["DEV_SHOW_RESET_LINK"] = "1"
    import app.db as db
    import app.main as main
    importlib.reload(db)
    importlib.reload(main)
    return TestClient(main.app)


def register(client: TestClient):
    r = client.post("/api/auth/register", json={"email":"beta@example.com","password":"VeryStrong12345","display_name":"Beta User"})
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


def test_health_and_landing(tmp_path):
    client = make_client(tmp_path)
    with client:
        assert client.get("/").status_code == 200
        health = client.get("/api/health").json()
        assert health["status"] == "ok"
        assert health["detector"] == "not_configured"


def test_register_login_profiles_rules_and_analysis(tmp_path):
    client = make_client(tmp_path)
    with client:
        csrf = register(client)
        me = client.get("/api/auth/me")
        assert me.status_code == 200
        assert me.json()["user"]["email"] == "beta@example.com"

        p = client.post("/api/profiles", headers={"X-CSRF-Token":csrf}, json={"name":"Personal","notes":"test"})
        assert p.status_code == 200
        profile_id = p.json()["id"]
        assert len(client.get("/api/profiles").json()) == 1

        rules = client.get("/api/rules").json()
        rules["medium_threshold"] = 25
        rules_payload = {k:v for k,v in rules.items() if k not in {"user_id","updated_at"}}
        rr = client.put("/api/rules", headers={"X-CSRF-Token":csrf}, json=rules_payload)
        assert rr.status_code == 200, rr.text

        event = client.post("/api/analyze-context", headers={"X-CSRF-Token":csrf}, json={
            "amount":120000,"profile_id":profile_id,"new_beneficiary":True,"privileged_action":True,
            "unknown_device":True,"caller_known":False,"urgency_language":True
        })
        assert event.status_code == 200, event.text
        assert event.json()["classification"] in {"HIGH","CRITICAL"}
        assert event.json()["model_mode"] == "context-only"
        assert client.get("/api/events").json()
        assert client.get("/api/audit").json()


def test_forgot_and_reset_password(tmp_path):
    client = make_client(tmp_path)
    with client:
        register(client)
        r = client.post("/api/auth/forgot-password", json={"email":"beta@example.com"})
        assert r.status_code == 200
        url = r.json().get("dev_reset_url")
        assert url and "token=" in url
        token = url.split("token=",1)[1]
        reset = client.post("/api/auth/reset-password", json={"token":token,"new_password":"DifferentStrong12345"})
        assert reset.status_code == 200, reset.text
        login = client.post("/api/auth/login", json={"email":"beta@example.com","password":"DifferentStrong12345"})
        assert login.status_code == 200


def test_csrf_required(tmp_path):
    client = make_client(tmp_path)
    with client:
        register(client)
        r = client.post("/api/profiles", json={"name":"Should fail"})
        assert r.status_code == 403


def test_audio_inspection_is_quality_only(tmp_path):
    import io
    import numpy as np
    import soundfile as sf
    client = make_client(tmp_path)
    with client:
        csrf = register(client)
        y = (0.1 * np.sin(2*np.pi*440*np.arange(16000)/16000)).astype("float32")
        buf = io.BytesIO()
        sf.write(buf, y, 16000, format="WAV")
        r = client.post("/api/audio/inspect", headers={"X-CSRF-Token":csrf}, files={"file":("tone.wav", buf.getvalue(), "audio/wav")})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["sample_rate"] == 16000
        assert body["model_mode"] == "quality-inspection-only"
        assert body["anti_spoof_model"] == "not_configured"
