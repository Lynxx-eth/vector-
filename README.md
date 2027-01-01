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
- Responsive layout, keyboard-visible focus states, accessible Escape-to-close dialogs with focus containment, semantic form submission, error boundary and reduced-motion support.
- A locally hosted vector world map generated from real geographic boundary data; the markers are approximate country centroids for registered asset metadata, not individual locations.
- Unit tests for repository/domain input validation and CSV cell safety.
- Playwright smoke tests for navigation, filtering, pagination, registration, breach preview, export and a mocked privacy-preserving password range check.
- Vercel static deployment configuration with baseline browser security headers.

### Not included yet

Production identity/authentication, PostgreSQL persistence, GitHub App installation, domain ownership challenges, scanner workers, HIBP credentials, notification delivery and operational monitoring require backend implementation and account-owned secrets. The UI must not be described as production security monitoring until these exist and pass the release gates in `docs/SECURITY-PLAN.md`.

## Requirements

- Node.js 22.12 or newer (tested target: 22.16.0)
- npm 10 or newer

## Local setup

```bash
npm install
npm run dev
```

The network-restricted build environment used to prepare this starter could not resolve the npm registry, so a lockfile could not be generated here. Run `npm install` on your development machine and commit the generated root `package-lock.json` before treating dependency installation as reproducible or moving to production. Once the lockfile is committed, CI and Vercel should use `npm ci`.

Vite serves the app at `http://localhost:5173`.

## Validation

```bash
npm run typecheck
npm run test
npm run build
npm run check
npm audit --audit-level=high
```

End-to-end tests (Chromium must be installed once):

```bash
npx playwright install chromium
npm run test:e2e
```

## Deployment

The repository includes `vercel.json` for a static Vite preview. Connect the repository to Vercel and use the committed build configuration. This deploys the demo frontend only. The first dependency install uses exact direct dependency versions; create and commit `package-lock.json` locally before the production release. Do not add production API keys as `VITE_*` variables: Vite embeds those values in browser assets. Server secrets belong only in a separately deployed backend's secret store.

## Design system

See [`docs/DESIGN-SYSTEM.md`](docs/DESIGN-SYSTEM.md) for the visual rules, icon policy and motion choices. The world map asset and its third-party notices are documented in [`docs/THIRD-PARTY-LICENSES.md`](docs/THIRD-PARTY-LICENSES.md); the required license texts are retained in [`docs/licenses/`](docs/licenses/).

## Security model

See [`docs/SECURITY-PLAN.md`](docs/SECURITY-PLAN.md) for authorization boundaries, credential handling, breach semantics, export protections and production release gates. The exact local validation scope and remaining release blockers are recorded in [`docs/RELEASE-AUDIT.md`](docs/RELEASE-AUDIT.md).

Key constraints:

- Only GitHub repositories and domains with verified ownership or explicit authorization can be scanned in production.
- Publicly visible email addresses are not automatically valid scan targets, and country must never be inferred from an individual's email address.
- Never collect, retrieve, store, display, log or export plaintext passwords, password dumps, credential pairs, tokens or raw scanner output.
- HIBP breach/account metadata is not a password retrieval endpoint. Pwned Passwords checks a password supplied by its owner and uses k-anonymity; it does not map leaked passwords to email addresses.
- GitHub scanner output must be redacted before it enters queues, logs, telemetry or storage.
- Notifications go only to verified asset owners or explicitly authorized security contacts.

## Technology

- React 19.3 + TypeScript 7.1
- Vite 8.4
- Motion for React 15 for restrained transitions
- Lucide React for SVG icons
- Recharts for data visualization
- Vitest and Playwright for automated checks

Dependencies are exact-version pinned; keep the lockfile committed and review automated update PRs before merging.


## Password exposure screening

Version 0.4.0 adds a browser-side owner-supplied password check using the Have I Been Pwned Pwned Passwords range API. The full password and complete SHA-1 hash are never sent to Exposure Intelligence, stored, logged or exported. The browser sends only the first five hash characters and compares the returned suffixes locally. The user must confirm they own the password or are authorized to assess it.

A match means the same password string appears in the Pwned Passwords corpus; it does not link that password to an email address or identify which account used it. Read [the password exposure design and limitations](docs/PASSWORD-EXPOSURE.md). This feature requires HTTPS (or localhost) and an available browser Web Crypto implementation.

## Visual review screenshots

Rendered preview screenshots are available in [`previews/`](previews/):

- [`overview.png`](previews/overview.png)
- [`global-intelligence.png`](previews/global-intelligence.png)
- [`breach-intelligence.png`](previews/breach-intelligence.png)
- [`breach-intelligence-mobile.png`](previews/breach-intelligence-mobile.png)

These are static design previews, not evidence of a running production deployment. The app remains a frontend preview until the backend and external integrations described above are implemented.
