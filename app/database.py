from __future__ import annotations

import os
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

import numpy as np
from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Text, create_engine, select, text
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


class Enrollment(Base):
    __tablename__ = "enrollments"
    profile_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    embedding: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    embedding_dim: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class CallSession(Base):
    __tablename__ = "call_sessions"
    session_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    profile_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    sample_rate: Mapped[int] = mapped_column(Integer, default=16000, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="ACTIVE", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AnalysisEvent(Base):
    __tablename__ = "analysis_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("call_sessions.session_id", ondelete="CASCADE"), index=True)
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
    session_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="INFO", nullable=False)
    detail: Mapped[str] = mapped_column(Text, default="", nullable=False)


def init_database() -> None:
    Base.metadata.create_all(bind=engine)


def migrate_legacy_enrollments() -> int:
    legacy_dir = BASE / "data" / "enrollments"
    if not legacy_dir.exists():
        return 0
    migrated = 0
    for path in legacy_dir.glob("*.npy"):
        try:
            arr = np.load(path).astype(np.float32).reshape(-1)
            if arr.size:
                save_enrollment(path.stem, arr)
                path.rename(path.with_suffix(".npy.migrated"))
                migrated += 1
        except Exception:
            continue
    return migrated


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


def save_enrollment(profile_id: str, embedding: np.ndarray) -> None:
    arr = np.asarray(embedding, dtype=np.float32).reshape(-1)
    with db_session() as db:
        row = db.get(Enrollment, profile_id)
        if row:
            row.embedding = arr.tobytes()
            row.embedding_dim = int(arr.size)
            row.updated_at = utcnow()
        else:
            db.add(Enrollment(profile_id=profile_id, embedding=arr.tobytes(), embedding_dim=int(arr.size)))


def load_enrollment(profile_id: str) -> Optional[np.ndarray]:
    with db_session() as db:
        row = db.get(Enrollment, profile_id)
        if not row:
            return None
        arr = np.frombuffer(row.embedding, dtype=np.float32).copy()
        return arr if arr.size == row.embedding_dim else None


def delete_enrollment(profile_id: str) -> bool:
    with db_session() as db:
        row = db.get(Enrollment, profile_id)
        if not row:
            return False
        db.delete(row)
        return True


def list_enrollments(limit: int = 100) -> list[dict]:
    with db_session() as db:
        rows = db.scalars(select(Enrollment).order_by(Enrollment.updated_at.desc()).limit(limit)).all()
        return [
            {
                "profile_id": r.profile_id,
                "embedding_dim": r.embedding_dim,
                "created_at": r.created_at.isoformat(),
                "updated_at": r.updated_at.isoformat(),
            }
            for r in rows
        ]


def create_call_session(session_id: str, profile_id: Optional[str], sample_rate: int) -> None:
    with db_session() as db:
        db.add(CallSession(session_id=session_id, profile_id=profile_id, sample_rate=sample_rate))


def update_call_session(session_id: str, *, profile_id: Optional[str] = None, sample_rate: Optional[int] = None) -> None:
    with db_session() as db:
        row = db.get(CallSession, session_id)
        if not row:
            return
        if profile_id is not None:
            row.profile_id = profile_id
        if sample_rate is not None:
            row.sample_rate = sample_rate


def close_call_session(session_id: str) -> None:
    with db_session() as db:
        row = db.get(CallSession, session_id)
        if row:
            row.status = "ENDED"
            row.ended_at = utcnow()


def save_analysis(session_id: str, risk: dict, context: dict) -> None:
    with db_session() as db:
        db.add(
            AnalysisEvent(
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
            )
        )


def list_incidents(limit: int = 50) -> list[dict]:
    with db_session() as db:
        rows = db.scalars(
            select(AnalysisEvent)
            .where(AnalysisEvent.classification.in_(["HIGH", "CRITICAL"]))
            .order_by(AnalysisEvent.created_at.desc())
            .limit(limit)
        ).all()
        return [
            {
                "id": r.id,
                "session_id": r.session_id,
                "created_at": r.created_at.isoformat(),
                "overall_risk": r.overall_risk,
                "classification": r.classification,
                "recommended_action": r.recommended_action,
                "reasons": r.reasons,
                "context": r.context,
            }
            for r in rows
        ]


def list_sessions(limit: int = 50) -> list[dict]:
    with db_session() as db:
        rows = db.scalars(select(CallSession).order_by(CallSession.created_at.desc()).limit(limit)).all()
        return [
            {
                "session_id": r.session_id,
                "profile_id": r.profile_id,
                "sample_rate": r.sample_rate,
                "status": r.status,
                "created_at": r.created_at.isoformat(),
                "ended_at": r.ended_at.isoformat() if r.ended_at else None,
            }
            for r in rows
        ]


def save_operator_event(session_id: Optional[str], event_type: str, severity: str, detail: str) -> dict:
    with db_session() as db:
        row = OperatorEvent(
            session_id=session_id,
            event_type=event_type[:40],
            severity=severity[:20],
            detail=detail[:2000],
        )
        db.add(row)
        db.flush()
        return {
            "id": row.id,
            "session_id": row.session_id,
            "event_type": row.event_type,
            "severity": row.severity,
            "detail": row.detail,
            "created_at": row.created_at.isoformat(),
        }
