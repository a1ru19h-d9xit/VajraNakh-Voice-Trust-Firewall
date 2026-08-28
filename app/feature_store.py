from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, Integer, String, Text, UniqueConstraint, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from .database import engine


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FeatureBase(DeclarativeBase):
    pass


class ApiCredential(FeatureBase):
    __tablename__ = "api_credentials"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    scopes: Mapped[str] = mapped_column(Text, default="analysis:read,analysis:write", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class UserPolicy(FeatureBase):
    __tablename__ = "user_policies"
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    high_value_threshold: Mapped[int] = mapped_column(Integer, default=500000, nullable=False)
    require_independent_verification: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    block_on_critical: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    unknown_device_step_up: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    new_beneficiary_step_up: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class IntegrationEndpoint(FeatureBase):
    __tablename__ = "integration_endpoints"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), default="webhook", nullable=False)
    endpoint: Mapped[str] = mapped_column(String(500), nullable=False)
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class TrustedDevice(FeatureBase):
    __tablename__ = "trusted_devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    device_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(100), default="Current browser", nullable=False)
    trusted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AccountMetadata(FeatureBase):
    __tablename__ = "account_metadata"
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    birth_date: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    avatar_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class CallFeedback(FeatureBase):
    __tablename__ = "call_feedback"
    __table_args__ = (UniqueConstraint("user_id", "session_id", name="uq_call_feedback_user_session"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    session_id: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    rating: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    comment: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


def init_feature_store() -> None:
    FeatureBase.metadata.create_all(bind=engine)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_api_credential(user_id: str, name: str, scopes: list[str]) -> dict:
    token = "vj_live_" + secrets.token_urlsafe(36)
    prefix = token[:14]
    with Session(engine) as db:
        row = ApiCredential(user_id=user_id, name=name.strip()[:80], token_hash=_token_hash(token), prefix=prefix, scopes=",".join(sorted(set(scopes))))
        db.add(row); db.commit(); db.refresh(row)
        return {"id": row.id, "name": row.name, "prefix": prefix, "token": token, "scopes": row.scopes.split(","), "created_at": row.created_at.isoformat()}


def list_api_credentials(user_id: str) -> list[dict]:
    with Session(engine) as db:
        rows = db.scalars(select(ApiCredential).where(ApiCredential.user_id == user_id).order_by(ApiCredential.created_at.desc())).all()
        return [{"id": r.id, "name": r.name, "prefix": r.prefix, "scopes": [s for s in r.scopes.split(",") if s], "created_at": r.created_at.isoformat(), "last_used_at": r.last_used_at.isoformat() if r.last_used_at else None, "revoked": r.revoked_at is not None} for r in rows]


def revoke_api_credential(user_id: str, credential_id: str) -> bool:
    with Session(engine) as db:
        row = db.scalar(select(ApiCredential).where(ApiCredential.id == credential_id, ApiCredential.user_id == user_id))
        if not row or row.revoked_at: return False
        row.revoked_at = utcnow(); db.commit(); return True


def resolve_api_credential(token: str) -> Optional[dict]:
    with Session(engine) as db:
        row = db.scalar(select(ApiCredential).where(ApiCredential.token_hash == _token_hash(token), ApiCredential.revoked_at.is_(None)))
        if not row: return None
        row.last_used_at = utcnow(); db.commit()
        return {"user_id": row.user_id, "credential_id": row.id, "scopes": [s for s in row.scopes.split(",") if s]}


def get_policy(user_id: str) -> dict:
    with Session(engine) as db:
        row = db.get(UserPolicy, user_id)
        if not row:
            row = UserPolicy(user_id=user_id); db.add(row); db.commit(); db.refresh(row)
        return {"high_value_threshold": row.high_value_threshold, "require_independent_verification": row.require_independent_verification, "block_on_critical": row.block_on_critical, "unknown_device_step_up": row.unknown_device_step_up, "new_beneficiary_step_up": row.new_beneficiary_step_up, "updated_at": row.updated_at.isoformat()}


def save_policy(user_id: str, payload: dict) -> dict:
    with Session(engine) as db:
        row = db.get(UserPolicy, user_id) or UserPolicy(user_id=user_id)
        row.high_value_threshold = max(0, min(int(payload.get("high_value_threshold", row.high_value_threshold or 500000)), 1_000_000_000))
        row.require_independent_verification = bool(payload.get("require_independent_verification", True)); row.block_on_critical = bool(payload.get("block_on_critical", True)); row.unknown_device_step_up = bool(payload.get("unknown_device_step_up", True)); row.new_beneficiary_step_up = bool(payload.get("new_beneficiary_step_up", True)); row.updated_at = utcnow(); db.add(row); db.commit()
    return get_policy(user_id)


def create_integration(user_id: str, name: str, endpoint: str, kind: str = "webhook") -> dict:
    secret = secrets.token_urlsafe(32)
    with Session(engine) as db:
        row = IntegrationEndpoint(user_id=user_id, name=name.strip()[:80], endpoint=endpoint.strip()[:500], kind=kind[:32], secret_hash=_token_hash(secret)); db.add(row); db.commit(); db.refresh(row)
        return {"id": row.id, "name": row.name, "kind": row.kind, "endpoint": row.endpoint, "enabled": row.enabled, "signing_secret": secret, "created_at": row.created_at.isoformat()}


def list_integrations(user_id: str) -> list[dict]:
    with Session(engine) as db:
        rows = db.scalars(select(IntegrationEndpoint).where(IntegrationEndpoint.user_id == user_id).order_by(IntegrationEndpoint.created_at.desc())).all()
        return [{"id": r.id, "name": r.name, "kind": r.kind, "endpoint": r.endpoint, "enabled": r.enabled, "created_at": r.created_at.isoformat()} for r in rows]


def delete_integration(user_id: str, integration_id: str) -> bool:
    with Session(engine) as db:
        row = db.scalar(select(IntegrationEndpoint).where(IntegrationEndpoint.id == integration_id, IntegrationEndpoint.user_id == user_id))
        if not row: return False
        db.delete(row); db.commit(); return True


def remember_device(user_id: str, device_hash: str, label: str, trusted: bool = False) -> dict:
    with Session(engine) as db:
        row = db.scalar(select(TrustedDevice).where(TrustedDevice.user_id == user_id, TrustedDevice.device_hash == device_hash))
        if not row:
            row = TrustedDevice(user_id=user_id, device_hash=device_hash, label=label[:100], trusted=trusted); db.add(row)
        row.last_seen_at = utcnow()
        if trusted: row.trusted = True
        db.commit(); db.refresh(row)
        return {"id": row.id, "label": row.label, "trusted": row.trusted, "created_at": row.created_at.isoformat(), "last_seen_at": row.last_seen_at.isoformat()}


def list_devices(user_id: str) -> list[dict]:
    with Session(engine) as db:
        rows = db.scalars(select(TrustedDevice).where(TrustedDevice.user_id == user_id).order_by(TrustedDevice.last_seen_at.desc())).all()
        return [{"id": r.id, "label": r.label, "trusted": r.trusted, "created_at": r.created_at.isoformat(), "last_seen_at": r.last_seen_at.isoformat()} for r in rows]


def forget_device(user_id: str, device_id: str) -> bool:
    with Session(engine) as db:
        row = db.scalar(select(TrustedDevice).where(TrustedDevice.id == device_id, TrustedDevice.user_id == user_id))
        if not row: return False
        db.delete(row); db.commit(); return True


def get_account_metadata(user_id: str) -> dict:
    with Session(engine) as db:
        row = db.get(AccountMetadata, user_id)
        if not row:
            return {"birth_date": None, "avatar_data_url": None}
        return {"birth_date": row.birth_date, "avatar_data_url": row.avatar_data_url, "updated_at": row.updated_at.isoformat()}


def save_account_metadata(user_id: str, birth_date: Optional[str], avatar_data_url: Optional[str]) -> dict:
    with Session(engine) as db:
        row = db.get(AccountMetadata, user_id) or AccountMetadata(user_id=user_id)
        row.birth_date = birth_date or None
        row.avatar_data_url = avatar_data_url or None
        row.updated_at = utcnow(); db.add(row); db.commit()
    return get_account_metadata(user_id)


def save_call_feedback(user_id: str, session_id: str, outcome: str, rating: Optional[int], comment: str) -> dict:
    with Session(engine) as db:
        row = db.scalar(select(CallFeedback).where(CallFeedback.user_id == user_id, CallFeedback.session_id == session_id))
        if not row:
            row = CallFeedback(user_id=user_id, session_id=session_id, outcome=outcome); db.add(row)
        row.outcome = outcome; row.rating = rating; row.comment = comment[:2000]; row.updated_at = utcnow(); db.commit(); db.refresh(row)
        return {"id": row.id, "session_id": row.session_id, "outcome": row.outcome, "rating": row.rating, "comment": row.comment, "updated_at": row.updated_at.isoformat()}


def list_call_feedback(user_id: str, limit: int = 100) -> list[dict]:
    with Session(engine) as db:
        rows = db.scalars(select(CallFeedback).where(CallFeedback.user_id == user_id).order_by(CallFeedback.updated_at.desc()).limit(limit)).all()
        return [{"id": r.id, "session_id": r.session_id, "outcome": r.outcome, "rating": r.rating, "comment": r.comment, "updated_at": r.updated_at.isoformat()} for r in rows]
