# VAJRANAKH — Voice Trust Firewall

VAJRANAKH is a **Zero-Trust Voice Security** application designed to reduce AI-cloned/synthetic-voice impersonation risk. It combines streaming audio evidence, user-owned speaker profiles, transaction context, risk fusion, and independent-verification policy.

**Tagline:** Trust the identity. Defeat the imitation.

> Security invariant: **never authorize a high-risk action from voice alone.**

## Pre-deployment status

The repository is in pre-deployment hardening. It is intentionally configured **not to auto-deploy**. The public launch requires an explicit final approval after preview, domain, SMTP, model-validation, database and security checks.

No demo users, voice profiles, incidents, transactions, or seeded operational records are created by the application.

## Product surfaces

- `/` — public animated landing page, accessible without an account.
- `/login` — email OTP sign-in or verified account creation.
- `/app` — authenticated VAJRANAKH Trust Console.
- PWA manifest/service worker — installable web-app shell on supported desktop/mobile browsers.
- `/ws/analyze` — authenticated live PCM streaming for the console and approved integrations.

## Account and data isolation

Every verified account owns its own data:

- `voice_profiles`
- `call_sessions`
- `analysis_events`
- `operator_events`

Profiles are addressed by UUID and all reads/writes are checked against the authenticated user. Cross-account profile access is covered by automated tests.

## Authentication and security controls

- Passwordless six-digit email OTP.
- Short OTP lifetime and verification-attempt cap.
- OTP request rate limits by email and hashed source address.
- Registration modes: `public`, `allowlist`, or `closed`.
- Server-side hashed session tokens.
- Secure + HttpOnly + SameSite=Strict auth cookie in production.
- CSRF cookie/header validation on state-changing browser requests.
- User-agent-bound sessions; optional IP binding.
- Origin checks for state-changing requests and WebSocket connections.
- WebSocket authentication before audio is accepted.
- Trusted-host allowlist.
- CSP, HSTS, frame denial, MIME-sniffing protection, restrictive Permissions Policy.
- Minimal public health response; deeper security status requires authentication.
- API docs disabled by default in production.
- Persistent security audit events.
- Non-root Docker runtime.
- PostgreSQL not exposed publicly in the production Blueprint.

## Database

Production uses managed PostgreSQL. Local development/standalone use can use SQLite.

Tables:

- `users`
- `otp_challenges`
- `auth_sessions`
- `security_events`
- `voice_profiles`
- `call_sessions`
- `analysis_events`
- `operator_events`
- `alembic_version`

Raw call audio is not persisted. Raw enrollment audio is converted to an embedding and discarded. Plaintext OTPs and session tokens are not stored in the database.

Schema changes are managed with Alembic. Render runs `alembic upgrade head` as the pre-deploy command.

See `docs/DATABASE.md`.

## Complete local preview

The Docker preview gives you the real website, a fresh PostgreSQL database, a local OTP inbox, and a local-only DB inspector:

```bash
docker compose up --build
```

Then open:

- VAJRANAKH: `http://localhost:8000`
- OTP inbox: `http://localhost:8025`
- Database inspector: `http://localhost:8081`

No records are seeded. Use the UI to create the first account/profile yourself.

To destroy all preview data and return to an empty DB:

```bash
docker compose down -v
```

See `docs/PREDEPLOY_PREVIEW.md`.

## Cross-platform strategy

The web/PWA console targets current browsers on Windows, macOS, Linux, Android, iOS and iPadOS. OS privacy controls still apply: a website cannot silently intercept arbitrary third-party application or call audio.

For meeting apps, telephony, contact centers and native clients, integrate through approved media APIs/gateways and the VAJRANAKH streaming backend. See `docs/INTEGRATIONS.md`.

## Detection pipeline

Current baseline capabilities:

- streaming audio analysis in 3-second windows with 1.5-second hop;
- spectral, temporal, pitch, MFCC-delta, clipping and signal-quality features;
- account-owned speaker enrollment;
- contextual risk inputs including transaction size, beneficiary novelty, privilege, device trust, caller familiarity and urgency;
- optional learned TorchScript anti-spoof model;
- explicit insufficient-evidence behavior;
- policy escalation to VERIFY/BLOCK for high-impact interactions.

### Important model limitation

The built-in forensic anomaly score is **heuristic and bounded**. It is not a trained deepfake probability. The current MFCC speaker embedding is also not production biometric authentication.

A production learned model can be configured with:

```bash
pip install -r requirements-ml.txt
export VAJRANAKH_ANTISPOOF_TORCHSCRIPT=/absolute/path/to/models/antispoof.pt
```

The repository includes `scripts/evaluate_antispoof.py`, which measures EER, false-accept rate, false-reject rate and balanced accuracy on a labeled real dataset. The tool refuses to substitute the heuristic fallback for learned-model validation.

Target evaluation should include ASVspoof-style generator-disjoint tests, codec/channel laundering, partial deepfakes and relevant Indian languages.

## Automated testing

GitHub Actions runs:

- Python tests on Linux, Windows and macOS;
- authentication/OTP/session tests;
- CSRF checks;
- two-account data-isolation checks;
- protected WebSocket streaming tests;
- common audio sample-rate regression tests;
- risk-policy regression tests;
- detection metric tests;
- Alembic upgrade/downgrade smoke tests;
- Python compilation checks;
- committed-secret/database hygiene checks.

## Deployment target

`render.yaml` defines:

- Docker web service;
- managed PostgreSQL;
- pre-deploy Alembic migration;
- generated auth secret;
- secure production cookie settings;
- manual deployment only (`autoDeployTrigger: off`).

The planned primary domain is **`vajranakh.in`**, subject to registrar purchase/availability confirmation. See `docs/DOMAIN_AND_LAUNCH.md`.

## Required production configuration

```text
AUTH_PEPPER=<generated 32+ byte random secret>
REGISTRATION_MODE=public
PUBLIC_ORIGIN=https://vajranakh.in
ALLOWED_HOSTS=vajranakh.in,www.vajranakh.in,<provider-hostname>
COOKIE_SECURE=1
TRUST_PROXY_HEADERS=1
EXPOSE_API_DOCS=0

SMTP_HOST=<transactional SMTP host>
SMTP_PORT=587
SMTP_USERNAME=<secret>
SMTP_PASSWORD=<secret>
SMTP_STARTTLS=1
OTP_FROM_EMAIL=security@vajranakh.in
```

SPF, DKIM and DMARC must be configured before production OTP mail is trusted.

## Work still required before a security-grade production claim

1. Integrate and validate a modern anti-spoof checkpoint on unseen generators/channels.
2. Replace MFCC speaker similarity with calibrated ECAPA/SASV or equivalent.
3. Add WebAuthn/passkeys or device-bound push for actual independent verification.
4. Add service/API tokens and tenant/service identities for large external integrations.
5. Add SIP/RTP/WebRTC/contact-center media gateway adapters.
6. Add centralized monitoring, alerting, structured audit export and abuse detection.
7. Add account export/deletion and finalized retention policy.
8. Encrypt/manage speaker-embedding keys according to customer/regulatory requirements.
9. Add dependency/SAST/DAST scanning and conduct an external penetration test.
10. Continuously evaluate Indian-language, codec, replay, partial-deepfake and adversarial-laundering performance.

## Research references

- ASVspoof 5 official baselines: https://github.com/asvspoof-challenge/asvspoof5
- AASIST reference implementation: https://github.com/clovaai/aasist
