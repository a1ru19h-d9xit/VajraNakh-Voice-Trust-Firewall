# VAJRANAKH — Voice Trust Firewall

VAJRANAKH is a runnable real-time **Zero-Trust Voice Security** MVP. It streams microphone audio, evaluates forensic audio signals, optionally compares the speaker to an enrolled voice profile, fuses those signals with transaction context, persists sessions/incidents, and converts risk into a security action.

**Tagline:** Trust the identity. Defeat the imitation.

## Current capabilities

- Live browser microphone capture over WebSocket.
- 3-second rolling analysis windows with 1.5-second hop.
- Spectral, temporal, pitch, MFCC-delta, clipping and signal-quality features.
- Database-backed voice-profile enrollment metadata + embedding storage.
- Persistent call sessions and HIGH/CRITICAL incident history.
- Persistent operator events for verification/pause actions.
- Transaction-aware zero-trust policy: sensitive actions cannot rely on voice alone.
- Optional TorchScript anti-spoof model adapter.
- SQLite for one-command development; PostgreSQL-ready through `DATABASE_URL`.
- Docker Compose stack with PostgreSQL.
- GitHub Actions test workflow.

## Important limitation

Without a trained anti-spoof checkpoint, VAJRANAKH does **not** claim a learned deepfake probability. The UI clearly reports `MVP forensic mode`. The built-in MFCC speaker representation is also an MVP mechanism—not production-grade biometric authentication.

## Fast local run (SQLite)

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000`.

The default database is automatically created at `data/vajranakh.db`. If an older `data/nivra.db` exists and the new database does not, VAJRANAKH copies it forward automatically so existing history is preserved.

## Docker run (PostgreSQL)

```bash
docker compose up --build
```

Then open `http://localhost:8000`.

## Optional ML dependencies

```bash
pip install -r requirements-ml.txt
export VAJRANAKH_ANTISPOOF_TORCHSCRIPT=/absolute/path/to/models/antispoof.pt
```

Expected model boundary:

- waveform input `[B,T]`
- 16 kHz sample rate
- `[B]`, `[B,1]`, or `[B,2]` output
- for 2 logits, index 1 is currently interpreted as spoof

Legacy `NIVRA_ANTISPOOF_TORCHSCRIPT` and `VOXTRUST_ANTISPOOF_TORCHSCRIPT` environment variables remain accepted as compatibility fallbacks.

Validate the exact checkpoint semantics and calibration before deployment.

## API

- `GET /api/health`
- `GET /api/incidents`
- `GET /api/sessions`
- `GET /api/enrollments`
- `POST /api/enroll`
- `DELETE /api/enrollments/{profile_id}`
- `POST /api/events`
- `WS /ws/analyze`

Interactive API docs are available at `/docs`.

## Database schema

VAJRANAKH persists four operational entities:

- `enrollments` — voice-profile embeddings and timestamps
- `call_sessions` — analysis session lifecycle
- `analysis_events` — rolling risk decisions and their context
- `operator_events` — manual verify/pause audit events

Raw call audio is **not persisted** by this MVP.

## Security invariants

- Voice similarity is not identity proof.
- Deepfake probability is not a final authentication factor.
- Poor audio creates uncertainty, not a fake “REAL” answer.
- High-impact actions can require independent verification regardless of voice score.
- Model outputs must be calibrated on the actual deployment domain before blocking decisions.
- Raw streamed call audio is not stored by default.

## Production work still required

1. Replace the MVP speaker representation with calibrated ECAPA/SASV.
2. Integrate and validate a trained ASVspoof-style anti-spoof model.
3. Add real identity/authentication, authorization/RBAC, tenant separation and secrets management.
4. Add a production migration workflow (Alembic) before schema evolution across deployed environments.
5. Connect device-bound passkey/push authentication instead of the current audit-only verification button.
6. Add SIP/RTP/WebRTC/contact-center ingestion for real telephony deployments.
7. Validate Indian-language and real codec performance using generator-disjoint/channel-disjoint evaluation.
8. Add retention policy controls and customer-managed encryption/key management for regulated deployments.

## Research references

- ASVspoof 5 official baselines: https://github.com/asvspoof-challenge/asvspoof5
- AASIST reference implementation: https://github.com/clovaai/aasist
