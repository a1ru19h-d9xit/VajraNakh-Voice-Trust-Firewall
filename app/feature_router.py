from __future__ import annotations

import base64
import re
import uuid
from datetime import date
from typing import Callable, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import AnalysisEvent, AuthSession, CallSession, OperatorEvent, SecurityEvent, User, VoiceProfile, engine, list_incidents, list_voice_profiles, utcnow
from .feature_store import (
    ApiCredential,
    IntegrationEndpoint,
    TrustedDevice,
    UserPolicy,
    create_api_credential,
    create_integration,
    delete_integration,
    forget_device,
    get_account_metadata,
    get_policy,
    init_feature_store,
    list_api_credentials,
    list_call_feedback,
    list_devices,
    list_integrations,
    remember_device,
    resolve_api_credential,
    revoke_api_credential,
    save_account_metadata,
    save_call_feedback,
    save_policy,
)

ALLOWED_SCOPES = {"incidents:read", "profiles:read", "model:read"}
ALLOWED_FEEDBACK = {"legitimate", "suspected_fraud", "false_positive", "uncertain"}
AVATAR_PREFIXES = ("data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,")
MAX_AVATAR_BYTES = 400_000


class ApiKeyCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    scopes: list[str] = Field(default_factory=lambda: ["incidents:read", "profiles:read", "model:read"], min_length=1, max_length=8)


class PolicyIn(BaseModel):
    high_value_threshold: int = Field(default=500000, ge=0, le=1_000_000_000)
    require_independent_verification: bool = True
    block_on_critical: bool = True
    unknown_device_step_up: bool = True
    new_beneficiary_step_up: bool = True


class IntegrationIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    endpoint: str = Field(min_length=8, max_length=500)
    kind: str = Field(default="webhook", pattern=r"^(webhook|siem|soc)$")


class DeviceIn(BaseModel):
    label: str = Field(default="Current browser", max_length=100)
    trusted: bool = False


class AccountDeleteIn(BaseModel):
    confirmation: str = Field(min_length=6, max_length=40)


class AccountMetadataIn(BaseModel):
    birth_date: Optional[str] = Field(default=None, max_length=10)
    avatar_data_url: Optional[str] = Field(default=None, max_length=600_000)


class CallFeedbackIn(BaseModel):
    session_id: str = Field(min_length=3, max_length=40)
    outcome: str = Field(pattern=r"^(legitimate|suspected_fraud|false_positive|uncertain)$")
    rating: Optional[int] = Field(default=None, ge=1, le=5)
    comment: str = Field(default="", max_length=2000)


def _uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise HTTPException(400, "Invalid identifier") from exc


def _validate_https_endpoint(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise HTTPException(400, "Integration endpoint must be an HTTPS URL")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        raise HTTPException(400, "Local/private integration endpoints are not allowed")
    if re.match(r"^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)", host):
        raise HTTPException(400, "Private network integration endpoints are not allowed")
    return value.strip()


def _validate_birth_date(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise HTTPException(400, "Birth date must use YYYY-MM-DD") from exc
    if parsed > date.today() or parsed.year < 1900:
        raise HTTPException(400, "Birth date is outside the supported range")
    return parsed.isoformat()


def _validate_avatar(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    prefix = next((p for p in AVATAR_PREFIXES if value.startswith(p)), None)
    if not prefix:
        raise HTTPException(400, "Profile picture must be PNG, JPEG or WebP")
    try:
        raw = base64.b64decode(value[len(prefix):], validate=True)
    except Exception as exc:
        raise HTTPException(400, "Invalid profile picture data") from exc
    if not raw or len(raw) > MAX_AVATAR_BYTES:
        raise HTTPException(400, "Profile picture must be smaller than 400 KB")
    return value


def _service_credential(authorization: str | None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer API credential required")
    token = authorization[7:].strip()
    if not token.startswith("vj_live_"):
        raise HTTPException(401, "Invalid API credential")
    credential = resolve_api_credential(token)
    if not credential:
        raise HTTPException(401, "Invalid or revoked API credential")
    return credential


def _require_scope(authorization: str | None, scope: str) -> dict:
    credential = _service_credential(authorization)
    if scope not in credential["scopes"]:
        raise HTTPException(403, f"API credential missing required scope: {scope}")
    return credential


def _model_traceability_payload() -> dict:
    return {
        "product": "VAJRANAKH",
        "risk_engine": "context-fusion-v2",
        "speaker_verification": "mfcc-mvp-not-biometric-grade",
        "anti_spoof": "runtime-configured-checkpoint-or-no-learned-model",
        "policy_invariant": "high-risk actions require independent verification",
        "disclosure": "Production accuracy must be measured on a documented, generator-disjoint evaluation set before publishing accuracy claims.",
    }


def build_feature_router(require_user: Callable, require_csrf: Callable, digest: Callable[[str], str]) -> APIRouter:
    init_feature_store()
    router = APIRouter(prefix="/api")

    @router.get("/security/overview")
    def security_overview(request: Request, user: dict = Depends(require_user)):
        device_hash = digest(request.headers.get("user-agent", ""))
        current = remember_device(user["user_id"], device_hash, "Current browser", trusted=False)
        with Session(engine) as db:
            active_sessions = db.scalars(select(AuthSession).where(AuthSession.user_id == user["user_id"], AuthSession.revoked_at.is_(None), AuthSession.expires_at > utcnow())).all()
            recent_events = db.scalars(select(SecurityEvent).where(SecurityEvent.user_id == user["user_id"]).order_by(SecurityEvent.created_at.desc()).limit(20)).all()
        return {"current_device": current, "devices": list_devices(user["user_id"]), "active_sessions": len(active_sessions), "recent_events": [{"event_type": e.event_type, "outcome": e.outcome, "detail": e.detail, "created_at": e.created_at.isoformat()} for e in recent_events], "passkeys": {"status": "production_domain_required", "reason": "WebAuthn attestation must be bound to the final HTTPS relying-party domain before activation."}}

    @router.get("/security/sessions")
    def security_sessions(user: dict = Depends(require_user)):
        with Session(engine) as db:
            rows = db.scalars(select(AuthSession).where(AuthSession.user_id == user["user_id"]).order_by(AuthSession.created_at.desc()).limit(50)).all()
            return {"items": [{"id": r.id, "created_at": r.created_at.isoformat(), "expires_at": r.expires_at.isoformat(), "revoked": r.revoked_at is not None, "current": r.id == user.get("session_id")} for r in rows]}

    @router.delete("/security/sessions/{session_id}")
    def revoke_session(session_id: str, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        session_id = _uuid(session_id)
        with Session(engine) as db:
            row = db.scalar(select(AuthSession).where(AuthSession.id == session_id, AuthSession.user_id == user["user_id"]))
            if not row: raise HTTPException(404, "Session not found")
            row.revoked_at = utcnow(); db.commit()
        return {"ok": True}

    @router.post("/security/devices/current")
    def trust_current_device(payload: DeviceIn, request: Request, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        return {"device": remember_device(user["user_id"], digest(request.headers.get("user-agent", "")), payload.label, payload.trusted)}

    @router.delete("/security/devices/{device_id}")
    def remove_device(device_id: str, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        if not forget_device(user["user_id"], _uuid(device_id)): raise HTTPException(404, "Device not found")
        return {"ok": True}

    @router.get("/policy")
    def read_policy(user: dict = Depends(require_user)): return {"policy": get_policy(user["user_id"])}

    @router.put("/policy")
    def write_policy(payload: PolicyIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)): return {"policy": save_policy(user["user_id"], payload.model_dump())}

    @router.get("/api-credentials")
    def api_credentials(user: dict = Depends(require_user)): return {"items": list_api_credentials(user["user_id"])}

    @router.post("/api-credentials")
    def issue_api_credential(payload: ApiKeyCreateIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        scopes = sorted(set(payload.scopes))
        if any(scope not in ALLOWED_SCOPES for scope in scopes): raise HTTPException(400, "Unsupported API scope")
        return {"credential": create_api_credential(user["user_id"], payload.name, scopes)}

    @router.delete("/api-credentials/{credential_id}")
    def remove_api_credential(credential_id: str, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        if not revoke_api_credential(user["user_id"], _uuid(credential_id)): raise HTTPException(404, "Credential not found")
        return {"ok": True}

    @router.get("/v1/whoami")
    def service_whoami(authorization: str | None = Header(default=None)):
        credential = _service_credential(authorization); return {"authenticated": True, "credential_id": credential["credential_id"], "scopes": credential["scopes"]}

    @router.get("/v1/incidents")
    def service_incidents(limit: int = 50, authorization: str | None = Header(default=None)):
        credential = _require_scope(authorization, "incidents:read"); return {"items": list_incidents(credential["user_id"], max(1, min(limit, 200)))}

    @router.get("/v1/profiles")
    def service_profiles(limit: int = 100, authorization: str | None = Header(default=None)):
        credential = _require_scope(authorization, "profiles:read"); return {"items": list_voice_profiles(credential["user_id"], max(1, min(limit, 200)))}

    @router.get("/v1/model")
    def service_model(authorization: str | None = Header(default=None)):
        _require_scope(authorization, "model:read"); return _model_traceability_payload()

    @router.get("/integrations")
    def integrations(user: dict = Depends(require_user)): return {"items": list_integrations(user["user_id"])}

    @router.post("/integrations")
    def add_integration(payload: IntegrationIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        endpoint = _validate_https_endpoint(payload.endpoint); return {"integration": create_integration(user["user_id"], payload.name, endpoint, payload.kind)}

    @router.delete("/integrations/{integration_id}")
    def remove_integration(integration_id: str, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        if not delete_integration(user["user_id"], _uuid(integration_id)): raise HTTPException(404, "Integration not found")
        return {"ok": True}

    @router.get("/account/metadata")
    def account_metadata(user: dict = Depends(require_user)):
        return {"metadata": get_account_metadata(user["user_id"])}

    @router.put("/account/metadata")
    def update_account_metadata(payload: AccountMetadataIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        return {"metadata": save_account_metadata(user["user_id"], _validate_birth_date(payload.birth_date), _validate_avatar(payload.avatar_data_url))}

    @router.get("/feedback")
    def feedback(limit: int = 100, user: dict = Depends(require_user)):
        return {"items": list_call_feedback(user["user_id"], max(1, min(limit, 200)))}

    @router.post("/feedback")
    def feedback_save(payload: CallFeedbackIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        with Session(engine) as db:
            owned = db.scalar(select(CallSession.session_id).where(CallSession.session_id == payload.session_id, CallSession.user_id == user["user_id"]))
        if not owned: raise HTTPException(404, "Call session not found")
        if payload.outcome not in ALLOWED_FEEDBACK: raise HTTPException(400, "Unsupported feedback outcome")
        return {"feedback": save_call_feedback(user["user_id"], payload.session_id, payload.outcome, payload.rating, payload.comment)}

    @router.get("/account/export")
    def export_account(user: dict = Depends(require_user)):
        uid = user["user_id"]
        with Session(engine) as db:
            account = db.get(User, uid)
            profiles = db.scalars(select(VoiceProfile).where(VoiceProfile.owner_user_id == uid)).all()
            sessions = db.scalars(select(CallSession).where(CallSession.user_id == uid)).all()
            analyses = db.scalars(select(AnalysisEvent).where(AnalysisEvent.user_id == uid)).all()
            operations = db.scalars(select(OperatorEvent).where(OperatorEvent.user_id == uid)).all()
            security = db.scalars(select(SecurityEvent).where(SecurityEvent.user_id == uid)).all()
        return {"export_version": 2, "account": {"id": account.id, "email": account.email, "display_name": account.display_name, "created_at": account.created_at.isoformat()} if account else None, "account_metadata": get_account_metadata(uid), "voice_profiles": [{"id": p.id, "name": p.name, "enrolled": p.embedding is not None, "created_at": p.created_at.isoformat()} for p in profiles], "call_sessions": [{"session_id": s.session_id, "profile_id": s.profile_id, "sample_rate": s.sample_rate, "status": s.status, "created_at": s.created_at.isoformat()} for s in sessions], "analysis_events": [{"id": a.id, "session_id": a.session_id, "risk": a.overall_risk, "classification": a.classification, "action": a.recommended_action, "model_mode": a.model_mode, "reasons": a.reasons, "context": a.context, "created_at": a.created_at.isoformat()} for a in analyses], "operator_events": [{"id": o.id, "event_type": o.event_type, "severity": o.severity, "detail": o.detail, "created_at": o.created_at.isoformat()} for o in operations], "security_events": [{"id": s.id, "event_type": s.event_type, "outcome": s.outcome, "detail": s.detail, "created_at": s.created_at.isoformat()} for s in security], "call_feedback": list_call_feedback(uid), "note": "Raw call audio and raw enrollment recordings are not retained by default."}

    @router.delete("/account")
    def delete_account(payload: AccountDeleteIn, user: dict = Depends(require_user), _: None = Depends(require_csrf)):
        if payload.confirmation.strip().upper() != "DELETE VAJRANAKH": raise HTTPException(400, "Confirmation phrase is incorrect")
        uid = user["user_id"]
        with Session(engine) as db:
            from .feature_store import AccountMetadata, CallFeedback
            for model in (ApiCredential, IntegrationEndpoint, TrustedDevice, AccountMetadata, CallFeedback):
                for row in db.scalars(select(model).where(model.user_id == uid)).all(): db.delete(row)
            policy = db.get(UserPolicy, uid)
            if policy: db.delete(policy)
            account = db.get(User, uid)
            if account: db.delete(account)
            db.commit()
        return {"ok": True, "deleted": True}

    @router.get("/model/traceability")
    def model_traceability(user: dict = Depends(require_user)): return _model_traceability_payload()

    return router
