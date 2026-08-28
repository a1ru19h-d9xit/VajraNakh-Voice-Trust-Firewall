from fastapi.testclient import TestClient

import app.main as main
from app.database import create_call_session, get_or_create_user
from app.main import app


def _login(client, monkeypatch, email="security-center@example.com", code=654321):
    monkeypatch.setattr(main, "COOKIE_SECURE", False)
    monkeypatch.setattr(main, "REGISTRATION_MODE", "public")
    monkeypatch.setattr(main.secrets, "randbelow", lambda _: code)
    monkeypatch.setattr(main, "send_otp_email", lambda address, otp: None)
    assert client.post("/api/auth/request-otp", json={"email": email}).status_code == 200
    assert client.post("/api/auth/verify-otp", json={"email": email, "code": f"{code:06d}"}).status_code == 200
    csrf = client.cookies.get("vajranakh_csrf")
    assert csrf
    return {"X-CSRF-Token": csrf, "Content-Type": "application/json"}


def test_security_center_policy_devices_sessions_api_credentials_and_integrations(monkeypatch):
    with TestClient(app) as client:
        headers = _login(client, monkeypatch)

        overview = client.get("/api/security/overview")
        assert overview.status_code == 200
        assert overview.json()["active_sessions"] >= 1
        assert overview.json()["passkeys"]["status"] == "production_domain_required"

        sessions = client.get("/api/security/sessions")
        assert sessions.status_code == 200
        assert any(item["current"] for item in sessions.json()["items"])

        policy = client.get("/api/policy")
        assert policy.status_code == 200
        assert policy.json()["policy"]["require_independent_verification"] is True

        updated = client.put(
            "/api/policy",
            headers=headers,
            json={
                "high_value_threshold": 750000,
                "require_independent_verification": True,
                "block_on_critical": True,
                "unknown_device_step_up": True,
                "new_beneficiary_step_up": True,
            },
        )
        assert updated.status_code == 200
        assert updated.json()["policy"]["high_value_threshold"] == 750000

        device = client.post(
            "/api/security/devices/current",
            headers=headers,
            json={"label": "Test browser", "trusted": True},
        )
        assert device.status_code == 200
        assert device.json()["device"]["trusted"] is True

        issued = client.post(
            "/api/api-credentials",
            headers=headers,
            json={"name": "CI integration", "scopes": ["incidents:read", "profiles:read", "model:read"]},
        )
        assert issued.status_code == 200
        credential = issued.json()["credential"]
        token = credential["token"]
        assert token.startswith("vj_live_")
        listed = client.get("/api/api-credentials").json()["items"]
        assert any(item["id"] == credential["id"] and "token" not in item for item in listed)

        bearer = {"Authorization": f"Bearer {token}"}
        whoami = client.get("/api/v1/whoami", headers=bearer)
        assert whoami.status_code == 200
        assert "incidents:read" in whoami.json()["scopes"]
        assert client.get("/api/v1/incidents", headers=bearer).status_code == 200
        assert client.get("/api/v1/profiles", headers=bearer).status_code == 200
        model = client.get("/api/v1/model", headers=bearer)
        assert model.status_code == 200
        assert model.json()["product"] == "VAJRANAKH"

        assert client.delete(f"/api/api-credentials/{credential['id']}", headers=headers).status_code == 200
        assert client.get("/api/v1/whoami", headers=bearer).status_code == 401

        limited = client.post(
            "/api/api-credentials",
            headers=headers,
            json={"name": "Profiles only", "scopes": ["profiles:read"]},
        ).json()["credential"]
        limited_bearer = {"Authorization": f"Bearer {limited['token']}"}
        assert client.get("/api/v1/profiles", headers=limited_bearer).status_code == 200
        assert client.get("/api/v1/incidents", headers=limited_bearer).status_code == 403

        blocked_local = client.post(
            "/api/integrations",
            headers=headers,
            json={"name": "Unsafe", "endpoint": "https://127.0.0.1/hook", "kind": "webhook"},
        )
        assert blocked_local.status_code == 400

        integration = client.post(
            "/api/integrations",
            headers=headers,
            json={"name": "SOC", "endpoint": "https://security.example.com/vajranakh", "kind": "soc"},
        )
        assert integration.status_code == 200
        created = integration.json()["integration"]
        assert created["signing_secret"]
        listed_integrations = client.get("/api/integrations").json()["items"]
        assert any(item["id"] == created["id"] and "signing_secret" not in item for item in listed_integrations)
        assert client.delete(f"/api/integrations/{created['id']}", headers=headers).status_code == 200

        exported = client.get("/api/account/export")
        assert exported.status_code == 200
        body = exported.json()
        assert body["account"]["email"] == "security-center@example.com"
        assert body["export_version"] == 2
        assert "account_metadata" in body
        assert "call_feedback" in body
        assert "raw" in body["note"].lower()

        traceability = client.get("/api/model/traceability")
        assert traceability.status_code == 200
        assert traceability.json()["product"] == "VAJRANAKH"
        assert "documented" in traceability.json()["disclosure"].lower()


def test_account_metadata_avatar_birthdate_and_feedback(monkeypatch):
    email = "profile-feedback@example.com"
    with TestClient(app) as client:
        headers = _login(client, monkeypatch, email, 454545)
        user_id = get_or_create_user(email)["id"]

        blank = client.get("/api/account/metadata")
        assert blank.status_code == 200
        assert blank.json()["metadata"]["birth_date"] is None

        tiny_png = "data:image/png;base64,iVBORw0KGgo="
        saved = client.put(
            "/api/account/metadata",
            headers=headers,
            json={"birth_date": "2000-01-02", "avatar_data_url": tiny_png},
        )
        assert saved.status_code == 200
        assert saved.json()["metadata"]["birth_date"] == "2000-01-02"
        assert saved.json()["metadata"]["avatar_data_url"] == tiny_png

        assert client.put(
            "/api/account/metadata",
            headers=headers,
            json={"birth_date": "2999-01-01", "avatar_data_url": None},
        ).status_code == 400
        assert client.put(
            "/api/account/metadata",
            headers=headers,
            json={"birth_date": None, "avatar_data_url": "data:text/html;base64,PHNjcmlwdD4="},
        ).status_code == 400

        session_id = "vj_feedback_test"
        create_call_session(session_id, user_id, None, 16000)
        feedback = client.post(
            "/api/feedback",
            headers=headers,
            json={"session_id": session_id, "outcome": "legitimate", "rating": 4, "comment": "Expected caller"},
        )
        assert feedback.status_code == 200
        assert feedback.json()["feedback"]["outcome"] == "legitimate"
        listed = client.get("/api/feedback")
        assert listed.status_code == 200
        assert any(item["session_id"] == session_id and item["rating"] == 4 for item in listed.json()["items"])

        other_user = get_or_create_user("other-feedback-owner@example.com")
        other_session = "vj_other_feedback"
        create_call_session(other_session, other_user["id"], None, 16000)
        forbidden = client.post(
            "/api/feedback",
            headers=headers,
            json={"session_id": other_session, "outcome": "uncertain", "rating": None, "comment": "Should not cross accounts"},
        )
        assert forbidden.status_code == 404

        exported = client.get("/api/account/export").json()
        assert exported["account_metadata"]["birth_date"] == "2000-01-02"
        assert any(item["session_id"] == session_id for item in exported["call_feedback"])


def test_security_center_mutations_require_csrf(monkeypatch):
    with TestClient(app) as client:
        _login(client, monkeypatch, "csrf-security@example.com", 333333)
        assert client.put("/api/policy", json={}).status_code == 403
        assert client.post("/api/api-credentials", json={"name": "bad", "scopes": ["profiles:read"]}).status_code == 403
        assert client.post("/api/integrations", json={"name": "bad", "endpoint": "https://security.example.com/h", "kind": "webhook"}).status_code == 403
        assert client.put("/api/account/metadata", json={"birth_date": None, "avatar_data_url": None}).status_code == 403
        assert client.post("/api/feedback", json={"session_id": "vj_nope", "outcome": "uncertain", "comment": ""}).status_code == 403
