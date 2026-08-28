# How to use VAJRANAKH

VAJRANAKH is a **voice trust and risk system**, not a standalone payment-authorisation mechanism. A LOW voice-risk result does not by itself approve a high-impact action.

## 1. Create or sign in to an account

1. Open the public VAJRANAKH website.
2. Select **Get started** or **Sign in**.
3. Enter your email address.
4. Enter the short-lived verification code delivered to that address.
5. The secure console opens after successful verification.

Google, Microsoft, Apple and passkey sign-in are production-readiness options. They remain disabled until real provider credentials and the final HTTPS relying-party domain are configured.

## 2. Complete your account profile

Inside the account panel you may set:

- Display name.
- Optional birth date.
- Optional PNG/JPEG/WebP profile picture up to 400 KB.

Birth date is intentionally optional because VAJRANAKH does not need it for voice-clone detection. Collecting less personal data reduces privacy risk.

## 3. Create a voice profile

A voice profile represents an identity whose voice you want to compare during analysis.

1. Enter a profile name such as `Personal`, `Finance approver`, or `Executive account`.
2. Select **Create profile**.
3. Select that profile from the live-analysis panel.
4. Record the requested clean enrollment sample in a quiet environment.

The raw enrollment recording is not retained after feature extraction by default. The current MVP speaker representation must be upgraded to a production-grade speaker-verification model before biometric-grade claims are made.

## 4. Understand transaction context

Transaction context helps the risk engine understand the consequence and circumstances of a request. It does **not** mean that VAJRANAKH executes the transaction.

- **Amount** — approximate financial value of the requested action.
- **New beneficiary** — funds/approval would go to a newly added recipient.
- **Privileged action** — the caller is requesting an administrative or sensitive change.
- **Unknown device** — the request is associated with a device not already trusted.
- **Known caller** — whether the caller/contact is expected or previously known.
- **Urgency / process bypass** — pressure to skip normal controls, act immediately, keep the request secret, or bypass approval.

Higher-impact context can require independent verification even when audio looks normal.

## 5. Start live analysis

1. Confirm the correct voice profile and context.
2. Select **Start live analysis**.
3. Grant microphone permission when the browser asks.
4. Keep the browser tab active and monitor the Trust Signals and Interaction Risk cards.

The browser sends short PCM audio chunks over an authenticated WebSocket. VAJRANAKH analyses the stream and stores analysis metadata; raw live-call audio is not retained by default.

## 6. Read the trust signals

- **Forensic anomaly** — interpretable acoustic/spectral anomaly signal; not a trained fake probability.
- **Learned anti-spoof** — appears only when a configured trained model contributes a score.
- **Speaker match** — similarity to the enrolled profile; a high match can still occur during targeted cloning.
- **Context risk** — risk contributed by transaction/device/caller/urgency context.
- **Audio quality** — whether the window contains enough usable clean speech for a reliable audio assessment.

## 7. Act on the decision

- **LOW** — continue with normal controls and monitoring.
- **ELEVATED** — use enhanced monitoring; do not bypass controls.
- **HIGH** — require independent verification.
- **CRITICAL** — pause/block the sensitive action and verify independently.

Independent verification should use a separate trusted factor or channel such as a passkey, registered-device approval, supervisor approval, hardware security key, or verified callback workflow once those systems are integrated.

## 8. Submit after-call feedback

After a call/session, classify the result as:

- Legitimate.
- Suspected fraud.
- False positive.
- Uncertain.

You can also provide an optional 1–5 rating and notes. Feedback is tied only to a session owned by your account. It is useful for quality review and future model/policy evaluation; it is not automatically used as model training data.

## 9. Security Center

The Security Center lets you:

- Review signed-in sessions.
- Trust or forget devices.
- Revoke non-current sessions.
- Configure zero-trust risk policies.
- Create scoped Bearer API credentials.
- Revoke API credentials.
- Configure HTTPS webhook/SIEM/SOC endpoints.
- Export your account data.
- Permanently delete your account.

## 10. Enterprise integration

Applications and enterprise systems can use scoped API credentials for supported `/api/v1` resources. Never embed API credentials in public browser JavaScript or a shipped mobile binary. Keep service credentials on a trusted backend and rotate/revoke them when necessary.

For full call-center/native coverage, integrate audio through approved SIP/RTP/WebRTC/native media paths rather than attempting to bypass operating-system audio sandboxing.

## 11. Local pre-deploy preview

From the repository root:

```bash
docker compose up --build
```

Local services:

- Website: `http://localhost:8000`
- Local OTP inbox: `http://localhost:8025`
- Local database inspector: `http://localhost:8081`

Destroy all local preview database state:

```bash
docker compose down -v
```

Never reuse the local preview database credentials in production.

## 12. Before production launch

Do not launch a high-stakes deployment until:

- The final anti-spoof checkpoint is benchmarked on relevant unseen attacks/channels/languages.
- Production-grade speaker verification replaces the MVP speaker matcher.
- The final HTTPS domain and email sender are configured.
- OAuth/passkeys are enabled only with real provider/RP credentials if desired.
- Managed PostgreSQL, backup/restore, monitoring and alerting are configured.
- Privacy/terms/compliance review is complete for the intended deployment.
- An external security assessment is completed for high-value use cases.
