# Privacy model

- Uploaded and live audio are decoded and analyzed in memory.
- Raw audio is not written to the SQLite database by the application.
- Analysis history stores metadata: verdict, scores, duration, sample rate, source, warnings, and timestamp.
- Local passwords use Argon2 hashing.
- Browser sessions are random tokens stored only as SHA-256 hashes server-side and protected by CSRF tokens for writes.
- Integration API tokens are shown once; only their hashes are stored.

If you add a cloud deployment, telemetry, remote storage, or third-party integrations, re-run a privacy and security review before use.
