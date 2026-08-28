# VAJRANAKH — Local Beta

A cleaned, local-first beta of the Voice Trust Firewall. This branch intentionally removes deployment-specific infrastructure and keeps only what is needed to run and test the product on a developer machine.

## What works locally
- Premium animated landing, login and dashboard UI with Aurora / Obsidian / Frost skins.
- Local email/password registration and login (Argon2 password hashing).
- Forgot-password flow. With the default `DEV_SHOW_RESET_LINK=1`, a local reset link is shown if SMTP is not configured.
- Optional Google, Microsoft and Apple OAuth/OIDC. Provider buttons automatically enable when the required `.env` credentials exist.
- SQLite account/session database with HttpOnly cookie sessions and CSRF protection for writes.
- Voice-profile metadata CRUD.
- Configurable context-risk rules and analysis history.
- Audit log.
- Audio quality inspection: duration, sample rate, RMS, peak, clipping and silence. Raw audio is not stored.
- LAN sharing by binding to `0.0.0.0:8000`.
- ASVspoof-style EER/minDCF/actDCF evaluation utility for detector score files.

## Important truth constraint
There is **no validated production anti-spoof model bundled**. The UI and API therefore show anti-spoof accuracy as `N/A` and audio mode as quality inspection only. Attach and benchmark a validated detector before making efficacy claims.

## Quick start (macOS)
Double-click `RUN_VAJRANAKH.command`, or run:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run_local.py
```

Local: `http://127.0.0.1:8000`

The launcher also prints a LAN URL such as `http://192.168.x.x:8000`. Devices must be on the same network and your firewall must allow Python/port 8000.

## Optional social login
Add provider credentials to `.env`.

- Google callback: `http://127.0.0.1:8000/auth/google/callback`
- Microsoft callback: `http://127.0.0.1:8000/auth/microsoft/callback`
- Apple callback: `http://127.0.0.1:8000/auth/apple/callback`

Provider consoles must allow the exact callback URI. Social auth cannot be fully tested without your own provider credentials.

## Forgot password
Local beta works without email delivery: request a reset and the UI displays a development reset link when `DEV_SHOW_RESET_LINK=1`. For email delivery, configure SMTP in `.env` and set `DEV_SHOW_RESET_LINK=0`.

## Beta evaluation
See `docs/BETA_TEST_PLAN.md`.

Evaluate a detector score CSV (`label,score`, higher = more bona fide):

```bash
python scripts/evaluate_scores.py scores.csv
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```
