# Integration contract — production phase

The 0.4.0 frontend is local-only. The routes below are a proposed backend contract; they are not implemented in this frontend preview.

## Authentication

All API routes except `/health` require a verified OIDC access token. The backend must validate issuer, audience, signature, expiry, tenant and role. Tenant identifiers must come from verified token claims or server-side membership records, never from a client-supplied organization ID alone.

## Proposed routes

| Method | Route | Contract |
|---|---|---|
| GET | `/api/v1/health` | Liveness/readiness without sensitive configuration details |
| GET | `/api/v1/dashboard` | Tenant-scoped aggregate counts and trend buckets |
| GET | `/api/v1/regions` | Region choices for documented asset metadata |
| GET/POST | `/api/v1/assets` | List or register an asset; new assets begin unverified |
| POST | `/api/v1/assets/:id/verification` | Start a GitHub installation or DNS TXT ownership challenge |
| GET | `/api/v1/assets/:id/verification` | Return current challenge status without secret challenge material |
| POST | `/api/v1/scans` | Queue a scan for a verified, authorized asset ID only |
| GET | `/api/v1/scans/:id` | Return scan state and safe summary |
| GET | `/api/v1/findings` | Tenant-scoped filtering and cursor pagination of redacted records |
| PATCH | `/api/v1/findings/:id` | Update triage/remediation state with audit event |
| POST | `/api/v1/breach-checks` | Request an individually authorized account check |
| GET | `/api/v1/breach-checks/:id` | Return breach metadata, never passwords |
| GET | `/api/v1/assets/:id/stealer-log-exposure` | For a verified customer-owned domain and eligible HIBP plan only, return minimized email/service-domain exposure metadata; never credentials |
| GET | `/api/v1/notifications` | List tenant notifications |
| POST | `/api/v1/notifications/:id/read` | Mark a notification read |
| POST | `/api/v1/reports` | Create a redacted report job from explicit filters |
| GET | `/api/v1/reports/:id/download` | Stream a time-limited, audited CSV download |

## GitHub scanner integration

1. User completes GitHub App installation and selects repositories.
2. Backend records installation ID and repository node IDs with granted permissions.
3. Ownership/authorization state is verified and audited.
4. API enqueues the internal asset ID.
5. An isolated worker obtains a short-lived installation token and scans only the selected repository.
6. Scanner output is redacted and normalized before persistence.
7. Findings become visible only to authorized users in the same organization.

Do not accept repository URLs as worker commands. Do not expose scanner output or secret values to the browser.

## Breach intelligence integration

- Store HIBP API key only in the backend secret manager.
- Check an address only after the authenticated user has confirmed ownership or documented authorization.
- Use verified-domain search only when the HIBP subscription and ownership requirements are met. Consider HIBP Pro stealer-log metadata for verified customer-owned domains; this can identify affected email aliases and service domains but does not return the captured password.
- Handle API rate limits, throttling and unavailable results distinctly; never convert an error into a clean result.
- Keep breach metadata, source, data classes and dates separate from password-exposure claims.
- Password screening is a separate first-party browser flow: a user submits their own candidate password, the browser computes the hash and queries the Pwned Passwords range endpoint using k-anonymity, then discards the password. The full password and complete hash must never transit our API. It must not run over collected account lists. If the user explicitly saves a result, persist only a check timestamp, match boolean and prevalence count.

## Notification contract

Send only to an organization-owned, verified contact selected in asset settings. Message content identifies the affected asset, finding category, source timestamp and remediation guidance. Never include secret values, passwords or full sensitive evidence. Record provider message ID, delivery state and the user/asset authorization basis in the audit log.
