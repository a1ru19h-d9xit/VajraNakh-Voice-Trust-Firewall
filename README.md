# VAJRANAKH — Voice Trust Firewall

VAJRANAKH is a real-time **Zero-Trust Voice Security** platform baseline. It streams microphone audio, evaluates forensic voice signals, can compare the current speaker with an enrolled voice profile, fuses those signals with transaction context, persists security events, and converts risk into policy actions.

**Tagline:** Trust the identity. Defeat the imitation.

## Launch architecture

- `/` — animated public landing page.
- `/login` — passwordless email OTP sign-in.
- `/app` — authenticated VAJRANAKH Trust Console.
- PostgreSQL in production; SQLite only for local development.
- No demo users, demo incidents, demo enrollments, or seeded operational records.
- Raw streamed call audio is not persisted by default.

## Security controls already implemented

- Six-digit email OTP with expiration.
- OTP request rate limits per email and source IP hash.
- Maximum OTP verification attempts.
- Authorized-email / authorized-domain access policy.
- Hashed session tokens stored server-side.
- Secure, HttpOnly, SameSite=Strict authentication cookie.
- Separate CSRF token and CSRF validation for state-changing APIs.
- Session binding to browser user-agent, with optional source-IP binding.
- Origin validation for state-changing HTTP requests and WebSocket connections.
- WebSocket authentication before live audio is accepted.
- Trusted-host allowlist support.
- Content Security Policy, HSTS, frame denial, MIME sniffing protection and restrictive Permissions Policy.
- Public health endpoint exposes minimal data; deeper security status requires authentication.
- Interactive API docs are disabled by default in production.
- Persistent security-event audit log.

## Database schema

VAJRANAKH creates an empty operational database. There is no seed script and no demo-data insertion path.

Authentication/security tables:

- `users`
- `otp_challenges`
- `auth_sessions`
- `security_events`

Voice-security tables:

- `enrollments`
- `call_sessions`
- `analysis_events`
- `operator_events`

## Production deployment

`render.yaml` defines a Render web service plus a managed PostgreSQL database. The application itself is Dockerized and can also run on any host that supports long-lived WebSockets and PostgreSQL.

Before public launch configure these environment variables:

```bash
AUTH_PEPPER=<32+ byte random secret>
PUBLIC_ORIGIN=https://your-domain.example
AUTH_ALLOWED_EMAILS=founder@example.com,security@example.com
# and/or
AUTH_ALLOWED_DOMAINS=yourcompany.com
ALLOWED_HOSTS=your-domain.example,www.your-domain.example,<provider-hostname>

SMTP_HOST=<smtp provider>
SMTP_PORT=587
SMTP_USERNAME=<smtp username>
SMTP_PASSWORD=<smtp secret>
SMTP_STARTTLS=1
OTP_FROM_EMAIL=security@your-domain.example

COOKIE_SECURE=1
TRUST_PROXY_HEADERS=1
EXPOSE_API_DOCS=0
```

Do not launch with placeholder values.

## Domain connection

Recommended canonical structure:

- `https://vajranakh.in` — public website and application.
- `https://www.vajranakh.in` — redirect to canonical domain.
- `security@vajranakh.in` — OTP sender after SPF/DKIM/DMARC are configured.

The repository does not purchase or register domains itself. Connect the chosen domain at the hosting/DNS provider, then set `PUBLIC_ORIGIN` and `ALLOWED_HOSTS` to the final values before enabling production login.

## Fast local run

For local development, copy `.env.example`, set `COOKIE_SECURE=0`, and use a development-only authorized email. Production security requirements intentionally fail closed when secure-cookie mode is enabled but required secrets/origin/SMTP/access policy are missing.

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Default local database: `data/vajranakh.db`.

## Docker + PostgreSQL

```bash
docker compose up --build
```

For a public deployment, use non-default database credentials/secrets or a managed database rather than the local Compose defaults.

## Current voice-security capabilities

- Live browser microphone capture over authenticated WebSocket.
- 3-second rolling analysis windows with 1.5-second hop.
- Spectral, temporal, pitch, MFCC-delta, clipping and signal-quality features.
- Database-backed voice-profile enrollment.
- Persistent call sessions and HIGH/CRITICAL incident history.
- Persistent operator events for verify/pause actions.
- Transaction-aware zero-trust policy: sensitive actions cannot rely on voice alone.
- Optional TorchScript anti-spoof model adapter.

## Important limitation

Without a trained anti-spoof checkpoint, VAJRANAKH does **not** claim a learned deepfake probability. The built-in MFCC speaker representation is also an MVP mechanism—not production-grade biometric authentication.

Optional model configuration:

```bash
pip install -r requirements-ml.txt
export VAJRANAKH_ANTISPOOF_TORCHSCRIPT=/absolute/path/to/models/antispoof.pt
```

Validate the exact checkpoint semantics, calibration and deployment-domain performance before using model output for blocking decisions.

## Security invariants

- Voice similarity is not identity proof.
- Deepfake probability is not a final authentication factor.
- Poor audio creates uncertainty, not a fake “REAL” answer.
- High-impact actions can require independent verification regardless of voice score.
- Raw streamed call audio is not stored by default.
- Authentication must fail closed when production configuration is incomplete.

## Highest-priority production work still required

1. Add Alembic migrations before long-lived production schema evolution.
2. Replace the MVP speaker representation with calibrated ECAPA/SASV.
3. Integrate and validate a trained modern anti-spoof model on generator-disjoint and channel-disjoint test sets.
4. Add role-based authorization and tenant boundaries beyond the current authenticated analyst role.
5. Add device-bound passkey/WebAuthn or trusted push verification for sensitive actions.
6. Add SIP/RTP/WebRTC/contact-center ingestion for telephony deployments.
7. Add structured application metrics, alerting, tracing and centralized security-log export.
8. Define retention/deletion policies and encryption/KMS strategy for regulated customers.
9. Perform dependency/SAST/DAST scanning and an external penetration test before handling real high-value workflows.
10. Validate multilingual Indian-language and real-codec performance continuously.

## Research references

- ASVspoof 5 official baselines: https://github.com/asvspoof-challenge/asvspoof5
- AASIST reference implementation: https://github.com/clovaai/aasist
