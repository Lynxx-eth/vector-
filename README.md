# Exposure Intelligence

A dark, restrained security-operations workspace for **authorized asset monitoring**. The current release is a frontend preview with fictional records and local-only state. It does not run scans, contact breach providers, send mail or connect to GitHub.

## Current release: 0.4.0

### Included and usable in preview mode

- Distinct Overview, Global intelligence, Repository scanner, Breach intelligence, Findings, Notifications, Reports and Settings screens.
- Country and region filtering over documented asset metadata.
- 64 deterministic fictional findings using `.example` email domains and repository fixtures.
- 30 / 40 / 50 result pagination, text search, source, severity and status filters.
- Asset registration with input validation and an explicit authorization confirmation.
- Verification-first workflow: registrations remain pending and cannot start a scan until backend verification exists.
- Clearly marked local demo scan queue action for demo-verified fixtures; no external scan is executed.
- Authorized email-check request form that explicitly reports no live provider is connected.
- Owner-supplied password exposure screening with HIBP Pwned Passwords k-anonymity: only a five-character SHA-1 hash prefix leaves the browser; matching is performed locally; the password is cleared after the check and never persisted, logged or exported.
- Finding detail, local remediation state, notification read state and report history.
- Redacted CSV export with quoting, spreadsheet formula neutralization and incident-level data-class metadata. A `Passwords` data class means the breach record reports that category; it does not reveal a password or prove that a particular account password is known.
- Local browser persistence for preview state; reset action available in Settings.
- Responsive layout, reduced-motion support and a mobile navigation drawer.
- Public preview screenshots under `previews/`.

### Explicitly not included

- A production backend, database, queue, worker, provider integration or scan engine.
- Authenticated multi-tenant access, billing, live email delivery or GitHub OAuth.
- Real breach records, real repository scans or any claim that an asset has been verified in production.

See `docs/RELEASE-AUDIT.md` for the current release boundary and `docs/SECURITY-PLAN.md` for the authorization and verification model.
