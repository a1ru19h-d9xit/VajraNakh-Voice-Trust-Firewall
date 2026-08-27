from __future__ import annotations

import os
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

import numpy as np
from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint, create_engine, func, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

BASE = Path(__file__).resolve().parent.parent
DATA_DIR = BASE / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DEFAULT_SQLITE = DATA_DIR / "vajranakh.db"
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DEFAULT_SQLITE}").strip()
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True, nullable=False)
    display_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    role: Mapped[str] = mapped_column(String(32), default="user", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class OtpChallenge(Base):
    __tablename__ = "otp_challenges"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[str] = mapped_column(String(254), index=True, nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    requested_ip_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    user_agent_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    user_agent_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    detail: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class VoiceProfile(Base):
    __tablename__ = "voice_profiles"
    __table_args__ = (UniqueConstraint("owner_user_id", "name", name="uq_voice_profile_owner_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    embedding: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    embedding_dim: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class CallSession(Base):
    __tablename__ = "call_sessions"
    session_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    profile_id: Mapped[Optional[str]] = mapped_column(ForeignKey("voice_profiles.id", ondelete="SET NULL"), nullable=True, index=True)
    sample_rate: Mapped[int] = mapped_column(Integer, default=16000, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="ACTIVE", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AnalysisEvent(Base):
    __tablename__ = "analysis_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    session_id: Mapped[str] = mapped_column(ForeignKey("call_sessions.session_id", ondelete="CASCADE"), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    overall_risk: Mapped[int] = mapped_column(Integer, nullable=False)
    classification: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(80), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    forensic_anomaly: Mapped[float] = mapped_column(Float, nullable=False)
    learned_spoof_probability: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    speaker_match: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    context_risk: Mapped[float] = mapped_column(Float, nullable=False)
    quality_score: Mapped[float] = mapped_column(Float, nullable=False)
    model_mode: Mapped[str] = mapped_column(String(60), nullable=False)
    reasons: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    context: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class OperatorEvent(Base):
    __tablename__ = "operator_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    session_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="INFO", nullable=False)
    detail: Mapped[str] = mapped_column(Text, default="", nullable=False)


def init_database() -> None:
    Base.metadata.create_all(bind=engine)


@contextmanager
def db_session() -> Iterator[Session]:
    session = Session(engine)
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def database_ok() -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def get_or_create_user(email: str) -> dict:
    with db_session() as db:
        row = db.scalar(select(User).where(User.email == email))
        if row is None:
            row = User(email=email)
            db.add(row)
            db.flush()
        row.last_login_at = utcnow()
        return {"id": row.id, "email": row.email, "display_name": row.display_name, "role": row.role, "is_active": row.is_active}


def update_user_profile(user_id: str, display_name: Optional[str]) -> dict:
    with db_session() as db:
        row = db.get(User, user_id)
        if row is None:
            raise ValueError("User not found")
        row.display_name = (display_name or "").strip()[:100] or None
        return {"id": row.id, "email": row.email, "display_name": row.display_name, "role": row.role}


def get_user_by_session(token_hash: str, ip_hash: Optional[str] = None, ua_hash: Optional[str] = None) -> Optional[dict]:
    now = utcnow()
    with db_session() as db:
        row = db.scalar(select(AuthSession).where(AuthSession.token_hash == token_hash, AuthSession.revoked_at.is_(None), AuthSession.expires_at > now))
        if row is None:
            return None
        if ip_hash and row.ip_hash != ip_hash:
            return None
        if ua_hash and row.user_agent_hash != ua_hash:
            return None
        user = db.get(User, row.user_id)
        if user is None or not user.is_active:
            return None
        return {"session_id": row.id, "user_id": user.id, "email": user.email, "display_name": user.display_name, "role": user.role, "expires_at": aware_utc(row.expires_at).isoformat()}


def create_otp_challenge(email: str, code_hash: str, expires_at: datetime, ip_hash: str, ua_hash: str) -> str:
    with db_session() as db:
        row = OtpChallenge(email=email, code_hash=code_hash, expires_at=expires_at, requested_ip_hash=ip_hash, user_agent_hash=ua_hash)
        db.add(row)
        db.flush()
        return row.id


def count_recent_otp_requests(email: str, ip_hash: str, minutes: int = 15) -> tuple[int, int]:
    since = utcnow() - timedelta(minutes=minutes)
    with db_session() as db:
        ec = db.scalar(select(func.count()).select_from(OtpChallenge).where(OtpChallenge.email == email, OtpChallenge.created_at >= since)) or 0
        ic = db.scalar(select(func.count()).select_from(OtpChallenge).where(OtpChallenge.requested_ip_hash == ip_hash, OtpChallenge.created_at >= since)) or 0
        return int(ec), int(ic)


def latest_otp_challenge(email: str) -> Optional[dict]:
    with db_session() as db:
        row = db.scalar(select(OtpChallenge).where(OtpChallenge.email == email, OtpChallenge.consumed_at.is_(None)).order_by(OtpChallenge.created_at.desc()).limit(1))
        if row is None:
            return None
        return {"id": row.id, "code_hash": row.code_hash, "attempts": row.attempts, "expires_at": aware_utc(row.expires_at), "ip_hash": row.requested_ip_hash, "ua_hash": row.user_agent_hash}


def fail_otp_attempt(challenge_id: str) -> None:
    with db_session() as db:
        row = db.get(OtpChallenge, challenge_id)
        if row:
            row.attempts += 1


def consume_otp(challenge_id: str) -> None:
    with db_session() as db:
        row = db.get(OtpChallenge, challenge_id)
        if row:
            row.consumed_at = utcnow()


def create_auth_session(user_id: str, token_hash: str, expires_at: datetime, ip_hash: str, ua_hash: str) -> None:
    with db_session() as db:
        db.add(AuthSession(user_id=user_id, token_hash=token_hash, expires_at=expires_at, ip_hash=ip_hash, user_agent_hash=ua_hash))


def revoke_auth_session(token_hash: str) -> None:
    with db_session() as db:
        row = db.scalar(select(AuthSession).where(AuthSession.token_hash == token_hash, AuthSession.revoked_at.is_(None)))
        if row:
            row.revoked_at = utcnow()


def log_security_event(event_type: str, outcome: str, ip_hash: str, detail: str = "", user_id: Optional[str] = None) -> None:
    with db_session() as db:
        db.add(SecurityEvent(user_id=user_id, event_type=event_type[:48], outcome=outcome[:20], ip_hash=ip_hash, detail=detail[:2000]))


def purge_expired_auth_records() -> None:
    stale = utcnow() - timedelta(days=7)
    with db_session() as db:
        for row in db.scalars(select(OtpChallenge).where(OtpChallenge.expires_at < stale)).all():
            db.delete(row)
        for row in db.scalars(select(AuthSession).where(AuthSession.expires_at < stale)).all():
            db.delete(row)


def create_voice_profile(user_id: str, name: str) -> dict:
    clean = " ".join(name.strip().split())[:80]
    if not clean:
        raise ValueError("Profile name is required")
    with db_session() as db:
        exists = db.scalar(select(VoiceProfile).where(VoiceProfile.owner_user_id == user_id, func.lower(VoiceProfile.name) == clean.lower()))
        if exists:
            raise ValueError("A profile with this name already exists")
        row = VoiceProfile(owner_user_id=user_id, name=clean)
        db.add(row)
        db.flush()
        return profile_dict(row)


def profile_dict(row: VoiceProfile) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "enrolled": bool(row.embedding and row.embedding_dim),
        "embedding_dim": row.embedding_dim,
        "created_at": aware_utc(row.created_at).isoformat(),
        "updated_at": aware_utc(row.updated_at).isoformat(),
    }


def list_voice_profiles(user_id: str, limit: int = 100) -> list[dict]:
    with db_session() as db:
        rows = db.scalars(select(VoiceProfile).where(VoiceProfile.owner_user_id == user_id).order_by(VoiceProfile.updated_at.desc()).limit(limit)).all()
        return [profile_dict(r) for r in rows]


def get_voice_profile(user_id: str, profile_id: str) -> Optional[dict]:
    with db_session() as db:
        row = db.scalar(select(VoiceProfile).where(VoiceProfile.id == profile_id, VoiceProfile.owner_user_id == user_id))
        return profile_dict(row) if row else None


def save_enrollment(user_id: str, profile_id: str, embedding: np.ndarray) -> None:
    arr = np.asarray(embedding, dtype=np.float32).reshape(-1)
    with db_session() as db:
        row = db.scalar(select(VoiceProfile).where(VoiceProfile.id == profile_id, VoiceProfile.owner_user_id == user_id))
        if row is None:
            raise ValueError("Voice profile not found")
        row.embedding = arr.tobytes()
        row.embedding_dim = int(arr.size)
        row.updated_at = utcnow()


def load_enrollment(user_id: str, profile_id: str) -> Optional[np.ndarray]:
    with db_session() as db:
        row = db.scalar(select(VoiceProfile).where(VoiceProfile.id == profile_id, VoiceProfile.owner_user_id == user_id))
        if row is None or row.embedding is None or not row.embedding_dim:
            return None
        arr = np.frombuffer(row.embedding, dtype=np.float32).copy()
        return arr if arr.size == row.embedding_dim else None


def delete_voice_profile(user_id: str, profile_id: str) -> bool:
    with db_session() as db:
        row = db.scalar(select(VoiceProfile).where(VoiceProfile.id == profile_id, VoiceProfile.owner_user_id == user_id))
        if row is None:
            return False
        db.delete(row)
        return True


def create_call_session(session_id: str, user_id: str, profile_id: Optional[str], sample_rate: int) -> None:
    with db_session() as db:
        db.add(CallSession(session_id=session_id, user_id=user_id, profile_id=profile_id, sample_rate=sample_rate))


def update_call_session(session_id: str, user_id: str, *, profile_id: Optional[str] = None, sample_rate: Optional[int] = None) -> None:
    with db_session() as db:
        row = db.scalar(select(CallSession).where(CallSession.session_id == session_id, CallSession.user_id == user_id))
        if row:
            if profile_id is not None:
                row.profile_id = profile_id
            if sample_rate is not None:
                row.sample_rate = sample_rate


def close_call_session(session_id: str, user_id: str) -> None:
    with db_session() as db:
        row = db.scalar(select(CallSession).where(CallSession.session_id == session_id, CallSession.user_id == user_id))
        if row:
            row.status = "ENDED"
            row.ended_at = utcnow()


def save_analysis(session_id: str, user_id: str, risk: dict, context: dict) -> None:
    with db_session() as db:
        db.add(AnalysisEvent(
            user_id=user_id,
            session_id=session_id,
            overall_risk=int(risk["overall_risk"]),
            classification=str(risk["classification"]),
            recommended_action=str(risk["recommended_action"]),
            confidence=float(risk["confidence"]),
            forensic_anomaly=float(risk["forensic_anomaly"]),
            learned_spoof_probability=risk.get("learned_spoof_probability"),
            speaker_match=risk.get("speaker_match"),
            context_risk=float(risk["context_risk"]),
            quality_score=float(risk["quality_score"]),
            model_mode=str(risk["model_mode"]),
            reasons=list(risk.get("reasons") or []),
            context=dict(context),
        ))


def list_incidents(user_id: str, limit: int = 50) -> list[dict]:
    with db_session() as db:
        rows = db.scalars(select(AnalysisEvent).where(AnalysisEvent.user_id == user_id, AnalysisEvent.classification.in_(["HIGH", "CRITICAL"])).order_by(AnalysisEvent.created_at.desc()).limit(limit)).all()
        return [{"id": r.id, "session_id": r.session_id, "created_at": aware_utc(r.created_at).isoformat(), "overall_risk": r.overall_risk, "classification": r.classification, "recommended_action": r.recommended_action, "reasons": r.reasons, "context": r.context} for r in rows]


def list_sessions(user_id: str, limit: int = 50) -> list[dict]:
    with db_session() as db:
        rows = db.scalars(select(CallSession).where(CallSession.user_id == user_id).order_by(CallSession.created_at.desc()).limit(limit)).all()
        return [{"session_id": r.session_id, "profile_id": r.profile_id, "sample_rate": r.sample_rate, "status": r.status, "created_at": aware_utc(r.created_at).isoformat(), "ended_at": aware_utc(r.ended_at).isoformat() if r.ended_at else None} for r in rows]


def save_operator_event(user_id: str, session_id: Optional[str], event_type: str, severity: str, detail: str) -> dict:
    with db_session() as db:
        if session_id:
            owned = db.scalar(select(CallSession.session_id).where(CallSession.session_id == session_id, CallSession.user_id == user_id))
            if not owned:
                raise ValueError("Session not found")
        row = OperatorEvent(user_id=user_id, session_id=session_id, event_type=event_type[:40], severity=severity[:20], detail=detail[:2000])
        db.add(row)
        db.flush()
        return {"id": row.id, "session_id": row.session_id, "event_type": row.event_type, "severity": row.severity, "detail": row.detail, "created_at": aware_utc(row.created_at).isoformat()}
