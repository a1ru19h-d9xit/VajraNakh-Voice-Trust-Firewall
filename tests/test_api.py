from __future__ import annotations

import importlib
import io
import os
from pathlib import Path

import numpy as np
import soundfile as sf
from fastapi.testclient import TestClient


def client(tmp_path: Path):
    os.environ["VAJRANAKH_DB_PATH"] = str(tmp_path / "test.db")
    import app.config as config
    import app.db as db
    import app.main as main
    importlib.reload(config)
    importlib.reload(db)
    importlib.reload(main)
    return TestClient(main.app), main


def register(c: TestClient):
    r = c.post("/api/auth/register", json={"email":"test@example.com","password":"StrongPassword123","display_name":"Tester"})
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


def wav_bytes():
    sr=16000
    x=(0.08*np.sin(2*np.pi*220*np.arange(sr*4)/sr)).astype("float32")
    out=io.BytesIO()
    sf.write(out,x,sr,format="WAV")
    return out.getvalue()


def test_health_auth_csrf_and_history(tmp_path):
    c, _ = client(tmp_path)
    with c:
        assert c.get("/").status_code == 200
        assert c.get("/api/health").json()["status"] == "ok"
        csrf = register(c)
        assert c.get("/api/auth/me").status_code == 200
        blocked = c.post("/api/integration/tokens", json={"label":"x"})
        assert blocked.status_code == 403
        token = c.post("/api/integration/tokens", headers={"X-CSRF-Token":csrf}, json={"label":"test"})
        assert token.status_code == 200
        assert token.json()["token"].startswith("vn_")


def test_audio_endpoint_with_mocked_detector(tmp_path, monkeypatch):
    c, main = client(tmp_path)
    fake={"source":"upload","duration_seconds":4.0,"sample_rate":16000,"rms":0.05,"peak":0.1,"silence_fraction":0.0,"clipping_fraction":0.0,"warnings":[],"verdict":"LIKELY_REAL","clone_score":0.1,"model_score":2.0,"bonafide_confidence_like":0.9,"model":"test","calibrated_probability":False}
    monkeypatch.setattr(main,"analyze",lambda samples,sample_rate,source="upload":{**fake,"source":source})
    with c:
        csrf=register(c)
        r=c.post("/api/audio/analyze",headers={"X-CSRF-Token":csrf},files={"file":("sample.wav",wav_bytes(),"audio/wav")})
        assert r.status_code==200,r.text
        assert r.json()["verdict"]=="LIKELY_REAL"
        assert len(c.get("/api/analyses").json())==1
