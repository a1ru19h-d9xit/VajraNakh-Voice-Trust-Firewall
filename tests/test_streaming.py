import io
import json

import numpy as np
import soundfile as sf
from fastapi.testclient import TestClient

from app.main import ENROLLMENTS, app


def _speech_like(sr=16000, seconds=3):
    t = np.arange(sr * seconds) / sr
    rng = np.random.default_rng(2026)
    y = (
        0.18 * np.sin(2 * np.pi * 145 * t)
        + 0.07 * np.sin(2 * np.pi * 290 * t)
        + 0.03 * np.sin(2 * np.pi * 435 * t)
    )
    y *= 0.65 + 0.35 * np.sin(2 * np.pi * 3.1 * t) ** 2
    y += 0.004 * rng.standard_normal(t.shape)
    return np.clip(y, -0.9, 0.9).astype("float32")


def test_health_and_streaming_policy_path():
    client = TestClient(app)
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    sr = 16000
    y = _speech_like(sr, 3)
    wav = io.BytesIO()
    sf.write(wav, y, sr, format="WAV")

    profile_id = "pytest_exec"
    profile_path = ENROLLMENTS / f"{profile_id}.npy"
    try:
        enrolled = client.post(
            "/api/enroll",
            files={"audio": ("enroll.wav", wav.getvalue(), "audio/wav")},
            data={"profile_id": profile_id},
        )
        assert enrolled.status_code == 200

        pcm = (y * 32767).astype("<i2").tobytes()
        with client.websocket_connect("/ws/analyze") as ws:
            session = ws.receive_json()
            assert session["type"] == "session"
            ws.send_text(
                json.dumps(
                    {
                        "type": "config",
                        "sample_rate": sr,
                        "profile_id": profile_id,
                        "context": {
                            "transaction_amount": 25_000_000,
                            "new_beneficiary": True,
                            "privileged_action": True,
                            "unknown_device": True,
                            "caller_known": False,
                            "urgency_language": True,
                        },
                    }
                )
            )
            assert ws.receive_json()["type"] == "configured"

            bytes_per_half_second = (sr // 2) * 2
            for i in range(0, len(pcm), bytes_per_half_second):
                ws.send_bytes(pcm[i : i + bytes_per_half_second])

            analysis = ws.receive_json()
            assert analysis["type"] == "analysis"
            assert analysis["risk"]["overall_risk"] >= 60
            assert analysis["risk"]["classification"] in {"HIGH", "CRITICAL"}
            assert analysis["risk"]["recommended_action"] != "CONTINUE"
    finally:
        profile_path.unlink(missing_ok=True)
