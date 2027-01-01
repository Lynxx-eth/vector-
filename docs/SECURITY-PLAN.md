# Security plan and production release gates

## Current status

The 0.4.0 application is a local frontend preview. It has no real authentication, backend, database, worker, scanner integration, breach-provider integration or email transport. The demo dataset is fictional and uses reserved `.example` domains. UI state is stored in browser local storage. Do not deploy it as an operational security scanner or expose real sensitive findings in this preview.

## Data handling

- Do not ingest credential dumps or scrape bulk personal email lists.
- Never ingest, retrieve, store, display, log, trace, notify or export raw passwords, password hashes submitted by users, API tokens, private keys or credential pairs.
- For secret scanners, redact output at the worker boundary before it enters queues, storage, traces, logs or analytics. Retain only detector type, non-reversible fingerprint, authorized asset ID, commit/path metadata, verification state and a short redacted evidence snippet.
- Encrypt sensitive identifiers at rest and restrict access by organization and role.
- Set documented retention windows and deletion workflows before production.
- Use synthetic data in development, CI, screenshots and demo environments.

## Authorization and asset ownership

- GitHub: verify the GitHub App installation and repository selection using a user-authorized flow. Request the minimum read permissions required. Never accept arbitrary Git URLs from a worker job.
- Domains: verify ownership using DNS TXT or an equivalent challenge before enabling domain-level intelligence.
- Workers accept internal asset IDs only and re-check the current authorization state before execution.
- Enforce outbound egress allowlists, block loopback/private/link-local/reserved IP ranges, defend against DNS rebinding, re-check DNS at connection time, limit redirects and isolate scanner containers.
- Jobs must have CPU, memory, process, execution-time and output-size limits.
- Do not scan public repositories simply because they can be accessed. Public visibility is not authorization.

## Authentication and API

- Use OIDC access tokens; validate issuer, audience, signature, expiry and authorized organization claims.
- Enforce organization-scoped RBAC and deny by default.
- Verify object-level access on every asset, scan, finding, export and report request.
- Use CSRF protection if cookies are used; strict CORS; secure, HttpOnly and SameSite cookies.
- Apply schema validation, request-size limits, rate limits and idempotency for job creation.
- Store service credentials in the hosting provider's secret manager, never in browser variables or source control.
- Audit asset verification, scan creation, finding access, export, deletion, role changes and notification sends.

## Breach and password exposure semantics

- HIBP account breach lookup returns breach metadata, not passwords.
- Domain search requires verified domain ownership and the appropriate subscription. HIBP stealer-log queries are also restricted to verified domains and eligible Pro subscriptions; they provide exposure metadata such as email and service-domain relationships, not plaintext passwords.
- Pwned Passwords uses k-anonymity: hash a password locally, send only the first five SHA-1 hash characters, compare returned suffixes locally, then discard the candidate password. The frontend implementation uses a transient password field and never sends the full password or complete hash to our API. Only use this flow for a password the account owner submits in a first-party password-check workflow.
- A password-corpus match does not establish which email address used the password. Never create an email-to-password association from the corpus. A result may be saved only as minimal user-authorized metadata (check timestamp, match boolean and prevalence count), never the candidate password, hash or HIBP response body.
- Do not allow bulk password testing against discovered accounts, credentials or dumps.

## Scanner design

- Choose a small, well-maintained set of scanners rather than indiscriminately running every repository. Duplicate engines increase false positives and do not guarantee completeness.
- Evaluate Gitleaks and TruffleHog for supported sources and output formats; review their current release status, license, provenance and security advisories before adoption.
- Run scanners in isolated ephemeral workers with scoped source access.
- Normalize findings, deduplicate fingerprints and apply verification rules.
- Store only redacted output. Fail closed if redaction fails.
- Scanner output must be treated as untrusted data and must never execute as instructions.

## CSV controls

- Export only an explicit allowlist of redacted finding metadata.
- Quote all cells and neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`). Strip control characters and normalize whitespace.
- Do not include passwords, hashes, tokens, raw output or unnecessary personal data.
- Include export actor, timestamp and filter metadata in an audit event on the backend.
- Test exports in supported spreadsheet applications before release.

## Browser and deployment controls

- The static preview sets CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` and COOP response headers through Vercel configuration.
- Revisit CSP when adding API domains, SSO, telemetry or file uploads; allow only the exact required origins.
- Never put secret API keys in `VITE_*` environment variables.
- Ensure production deployments use HTTPS and secure cookies at the API.
- Disable indexing for the preview. Review whether production documentation should be indexed separately.

## Required release gates before production data

- [ ] AuthN/AuthZ integration and negative tests (cross-tenant access denied).
- [ ] Database encryption, backup/restore, deletion and retention tests.
- [ ] GitHub App ownership and installation verification.
- [ ] DNS ownership verification and safe DNS resolution.
- [ ] Worker isolation, egress policy and resource limits.
- [ ] Scanner redaction unit and integration tests.
- [ ] HIBP key storage, authorized account/domain checks, and rate-limit handling.
- [ ] Notification sender verification, unsubscribe/contact policy and abuse limits.
- [ ] CSV formula-injection and privacy tests.
- [ ] Dependency audit, secret scan, SAST and DAST.
- [ ] Threat model and independent security review.
- [ ] Monitoring, incident response and vulnerability disclosure process.

A green frontend build is not a security certification. Do not use real customer or breach data until every applicable release gate has passed.
