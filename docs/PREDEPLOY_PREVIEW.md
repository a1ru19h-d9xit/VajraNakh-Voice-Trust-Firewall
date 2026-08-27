# VAJRANAKH pre-deployment preview

This preview runs the real application locally. It contains **no seeded/demo data**. Data appears only after you create a verified local account and use the product.

## What the preview includes

- VAJRANAKH web application: `http://localhost:8000`
- Local OTP inbox (Mailpit): `http://localhost:8025`
- Local PostgreSQL inspector (Adminer): `http://localhost:8081`
- PostgreSQL itself is not exposed to the host network.

## Start

From the repository root:

```bash
docker compose up --build
```

Open `http://localhost:8000`.

## Test account creation

1. Click **Create account**.
2. Enter any email address you control for the local preview. No external email is sent.
3. Open `http://localhost:8025`.
4. Open the VAJRANAKH verification email and copy the six-digit OTP.
5. Verify the account and enter the secure console.

The local Mailpit inbox is a development tool only. Production uses the configured external SMTP provider.

## Test profiles and detection

1. Create a voice profile in **Your voice profiles**.
2. Select it.
3. Enroll a six-second voice sample.
4. Start live analysis and approve microphone permission.
5. Change transaction/context controls while speaking.
6. Confirm HIGH/CRITICAL contexts require independent verification even when the audio signal appears reassuring.
7. Sign out and verify `/app` redirects back to `/login`.

## Inspect the database

Open `http://localhost:8081` and use:

- System: `PostgreSQL`
- Server: `db`
- Username: `vajranakh`
- Password: `vajranakh-local-only`
- Database: `vajranakh`

Inspect these tables:

- `users`
- `otp_challenges`
- `auth_sessions`
- `security_events`
- `voice_profiles`
- `call_sessions`
- `analysis_events`
- `operator_events`
- `alembic_version`

Before creating an account, operational/user tables should contain no application data.

## Reset to a completely empty database

```bash
docker compose down -v
```

The next `docker compose up --build` recreates a fresh empty PostgreSQL database and reapplies schema migrations. No seed step exists.

## Security boundary

The preview stack binds the web app, OTP inbox, and Adminer to `127.0.0.1` only. Do **not** use the preview passwords, Mailpit service, Adminer service, or `COOKIE_SECURE=0` configuration in production.

## Stop

```bash
docker compose down
```
