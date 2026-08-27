# VAJRANAKH Security Policy

VAJRANAKH is security-sensitive software. Please do not open public issues containing credentials, authentication bypass details, private voice data, or exploitable vulnerability information.

## Reporting

For a production deployment, configure a dedicated security contact on the project domain (for example `security@vajranakh.in`) and publish it in `/.well-known/security.txt`.

Until that domain mailbox exists, repository owners should use a private communication channel for vulnerability reports.

## Launch requirements

A public deployment should not be considered production-ready unless all of the following are true:

- PostgreSQL is used instead of local SQLite.
- `AUTH_PEPPER` is a unique high-entropy secret and is stored only in the hosting secret manager.
- `PUBLIC_ORIGIN` matches the exact HTTPS origin.
- `AUTH_ALLOWED_EMAILS` and/or `AUTH_ALLOWED_DOMAINS` explicitly restrict console access.
- SMTP is configured for OTP delivery with SPF, DKIM and DMARC on the sender domain.
- `COOKIE_SECURE=1` and TLS is enforced end-to-end.
- `ALLOWED_HOSTS` includes only the production domain(s) and required provider hostname.
- API docs remain disabled unless there is a specific administrative need.
- Database backups, retention, encryption and recovery procedures are documented.
- The anti-spoof and speaker-verification models have deployment-domain calibration evidence.
- External penetration testing is completed before protecting real high-value transactions.

## Security model

Voice evidence is never treated as sufficient authorization for a high-impact action. Independent verification must remain available even when voice and speaker signals appear reassuring.
