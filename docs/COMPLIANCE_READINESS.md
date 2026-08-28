# VAJRANAKH compliance readiness

This document is an engineering checklist, **not a legal opinion or certification**. Production operators must obtain appropriate legal/security review for their jurisdiction, sector, deployment model, and customer contracts.

## India: DPDP Act / Rules readiness

The Digital Personal Data Protection Rules, 2025 were notified in November 2025 with staged commencement. As of the pre-launch engineering period in August 2026, do not represent VAJRANAKH as automatically compliant with provisions that have not yet commenced or as legally certified.

Engineering posture:

- Data minimization: birth date is optional; raw call audio is not retained by default.
- Purpose limitation: voice profiles and analysis metadata are used for the security workflow described to the user/operator.
- Account-level access controls and authenticated mutation endpoints.
- Account data export and account deletion controls.
- Security-event and operator-event audit trails.
- User-visible explanation of stored versus non-retained data.
- No invented consent/compliance badge in the UI.
- Review notices, consent language, grievance/contact process, retention periods, breach procedures, processor/vendor agreements, and children/minor flows before public launch.

Official reference: Ministry of Electronics and Information Technology, Digital Personal Data Protection Rules, 2025, Gazette notification G.S.R. 846(E), 13 November 2025.

## CERT-In readiness

CERT-In's 28 April 2022 directions require covered service providers, intermediaries, data centres, body corporates and government organisations to enable logs of ICT systems and maintain them securely for a rolling 180 days within Indian jurisdiction, along with other applicable reporting/direction requirements.

Before a covered production deployment:

- Establish a security point of contact and incident-response owner.
- Centralize security/application/infrastructure logs.
- Confirm applicable logs are retained for the required period and location.
- Synchronize infrastructure clocks using an acceptable time source.
- Document the incident-reporting process and escalation contacts.
- Ensure sensitive application data is not unnecessarily copied into operational logs.
- Test log retrieval and incident evidence export.

Official reference: CERT-In Directions under section 70B of the Information Technology Act, No. 20(3)/2022-CERT-In, 28 April 2022.

## Security controls already present in the application

- Passwordless email OTP with expiration and attempt limits.
- Secure, HttpOnly, SameSite production session cookies.
- CSRF protection for browser mutations.
- Origin validation for state-changing requests and WebSocket connections when configured.
- Trusted-host support.
- Content Security Policy and browser hardening headers.
- Per-account profile/session/incident isolation.
- Scoped, revocable Bearer API credentials stored only as hashes.
- Integration signing secrets shown once and stored only as hashes.
- HTTPS-only integration endpoint validation and blocking of private/loopback destinations.
- Account data export/deletion.
- Dependency vulnerability audit and Bandit static scan in CI.
- Docker non-root runtime and health check.
- Versioned database migrations.

## Required external launch review

- Final privacy notice and terms.
- Production email sender/domain controls (SPF/DKIM/DMARC).
- Real OAuth provider terms/configuration if social login is activated.
- WebAuthn relying-party configuration if passkeys are activated.
- External penetration test for a high-stakes deployment.
- Backup/restore drill.
- Infrastructure monitoring and alerting.
- Sector-specific review for banking, payments, government, telecom, healthcare, or other regulated deployments.
- Data-retention and deletion schedule agreed with the operator.

## Marketing language to avoid until independently supported

Do not publish claims such as:

- "100% secure" / "unhackable" / "bug free".
- "99.5% accurate" unless measured on a documented relevant benchmark.
- "ISO 27001 certified", "SOC 2 compliant", or equivalent without the actual certification/audit basis.
- "Government approved" unless a competent authority has explicitly provided that approval.

Prefer precise statements about implemented controls, measured test results, model configuration, and remaining launch gates.
