# VAJRANAKH Premium roadmap

This document is a product plan only. Premium billing, checkout, paid entitlements, and artificial feature locks are **not enabled in the pre-launch build**.

## Product principle

The free/core product must remain useful for individual voice-security workflows. Premium should pay for scale, collaboration, enterprise controls, advanced integrations, operational support, and higher-cost model infrastructure—not for basic safety.

## Planned Premium

- Larger voice-profile and incident-history limits.
- Advanced risk-rule templates and organization policy presets.
- Multi-device posture and richer trusted-device intelligence.
- Advanced incident reports and export formats.
- Expanded API rate limits and webhook delivery controls.
- Model-version and evaluation dashboards.
- More detailed partial-manipulation localization when production models support it.
- Priority model updates and advanced anti-spoof model options where infrastructure permits.
- Longer configurable retention windows with privacy controls.
- Priority support.

## Planned Team / Business

- Organization workspaces.
- Role-based access: Admin, Supervisor, Analyst, Auditor, Read-only.
- Team voice-profile ownership and delegated administration.
- Supervisor approval and independent-verification workflows.
- Shared incident queues and case assignment.
- Managed policies and policy version history.
- SSO readiness (OIDC/SAML) and domain verification.
- SIEM/SOC connectors and signed webhook retries.
- Central device/session management.
- Organization-level audit trail and reports.
- Configurable data-retention policies.

## Planned Enterprise

- SIP/RTP/WebRTC/contact-center integration gateway.
- Native/SDK integration packages for approved client platforms.
- On-premises / private-cloud / edge deployment options.
- Customer-managed keys or managed KMS integration.
- Advanced tenant isolation and deployment controls.
- Regional data residency options where operationally supported.
- Enterprise SSO/SCIM provisioning.
- Custom risk policies and approval chains.
- Higher-capacity streaming analysis infrastructure.
- Dedicated observability, SLA options, backup/restore validation and deployment support.
- Security assessment / procurement evidence package.

## Never turn these into paid-only safety features

- Secure authentication.
- CSRF/origin/session protection.
- Account isolation.
- Data export and account deletion.
- Clear disclosure when a learned anti-spoof model is not configured.
- The invariant that voice alone cannot authorize a high-risk action.

## Activation trigger

When the project owner explicitly says **premium**, use this roadmap as the starting specification. Before implementation, confirm current model/hosting costs, billing provider, legal/tax requirements, usage limits, and which Premium/Business/Enterprise tier is actually being activated.
