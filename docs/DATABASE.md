# VAJRANAKH database

Production uses managed PostgreSQL through `DATABASE_URL`. Local development uses `data/vajranakh.db` (SQLite). The production database starts empty: the application does not seed demo users, profiles, incidents, transactions, or audio.

## Data model

| Table | Purpose | Sensitive fields | Ownership / retention notes |
|---|---|---|---|
| `users` | Verified VAJRANAKH accounts | email, display name | One row is created only after successful OTP verification. |
| `otp_challenges` | Short-lived sign-in challenges | hashed OTP, hashed source IP, hashed user-agent | Expired records are purged; raw OTP values are never stored. |
| `auth_sessions` | Signed-in browser sessions | hashed session token, hashed client metadata | Raw session token exists only in the secure browser cookie. Revocable and expiring. |
| `security_events` | Authentication/security audit trail | hashed source IP, event metadata | Do not place OTPs, session tokens, or raw audio in event detail. |
| `voice_profiles` | User-created protected voice identities | speaker embedding | Scoped by `owner_user_id`; raw enrollment audio is not persisted. |
| `call_sessions` | Live analysis lifecycle | profile reference, timestamps | Scoped by `user_id`. |
| `analysis_events` | Rolling risk decisions | risk evidence and transaction context | Scoped by `user_id`; no raw audio column. |
| `operator_events` | Verify/pause audit actions | operator action metadata | Scoped by `user_id`. |

## Relationships

```text
users
 ├── auth_sessions
 ├── voice_profiles
 │    └── call_sessions
 │          └── analysis_events
 ├── call_sessions
 ├── analysis_events
 └── operator_events

otp_challenges and security_events are authentication/security audit records.
```

## What is deliberately not stored

- Live raw call audio
- Raw enrollment recordings after the embedding is produced
- Plaintext OTP codes
- Plaintext session tokens
- Demo identities or fake incidents

## Production access

The PostgreSQL instance is configured with an empty external `ipAllowList`, which blocks direct public database connections. The application connects using the managed internal connection string. Do not expose PostgreSQL to the internet merely to inspect it.

For operational inspection, use the hosting provider's authenticated database console/PSQL access. For end users, expose only account-scoped product APIs; never provide a generic database browser through the public website.

## Backup and retention before launch

Before production traffic, define:

1. Automated encrypted database backups and restore testing.
2. OTP/auth-session cleanup cadence.
3. Incident retention duration appropriate to the deployment customer.
4. Account deletion/export handling.
5. Encryption/key-management policy for speaker embeddings.
6. A migration workflow (Alembic) before changing a live schema.

## Empty-database verification

Immediately before first public launch, verify the following counts are all zero:

```sql
SELECT COUNT(*) FROM users;
SELECT COUNT(*) FROM voice_profiles;
SELECT COUNT(*) FROM call_sessions;
SELECT COUNT(*) FROM analysis_events;
SELECT COUNT(*) FROM operator_events;
```

`otp_challenges`, `auth_sessions`, and `security_events` should also be empty on a brand-new deployment before the first sign-in.
