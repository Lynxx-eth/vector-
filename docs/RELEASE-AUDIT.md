# Release audit — 0.4.0

## Scope

This audit covers the frontend source, the privacy-preserving owner-supplied password range check, the current local preview, and the visual review renders. It is not a production security certification. There is still no production backend, authentication service, GitHub App integration, database, or live HIBP account-breach integration in this release.

## Changes in 0.4.0

- Added an owner-supplied password exposure check using HIBP Pwned Passwords k-anonymity.
- Hashes are computed in the browser; only the first five hexadecimal characters of the SHA-1 digest are sent to the public range endpoint; the full suffix comparison occurs locally.
- Added response padding, omitted credentials, disabled caching, no-referrer requests, and immediate input/authorization clearing after each check.
- The screen explicitly distinguishes a password-corpus match from a claim that a specific email account used that password.
- No password, full hash, HIBP response body, raw secret evidence, or credential pair is persisted, logged, or exported.
- Added unit and end-to-end tests for response parsing, prefix-only requests, privacy request options, and cleared input.
- Updated release metadata and password exposure documentation.

## Checks performed in this environment

| Check | Result | Notes |
|---|---|---|
| TypeScript / TSX syntax parse | Passed | App.tsx, pwned-passwords.ts and security.ts transpile without syntax diagnostics using the globally available TypeScript compiler. |
| Password checker runtime assertions | Passed | 10 local assertions covering match parsing, zero-count padding, absent/malformed suffixes, case handling, mocked hash-range response, prefix-only URL, padding header, omitted credentials and no-referrer behavior. No real password was sent to HIBP. |
| CSS parser | Passed | No stylesheet parse errors. |
| Chromium visual renders | Passed | Desktop overview, global intelligence, breach intelligence, and mobile breach-intelligence preview generated from the project's stylesheet. No horizontal overflow at the tested 390px mobile viewport. |
| JSON validation | Passed | Root and web package manifests, web TypeScript configuration and Vercel configuration. |
| Full npm build/typecheck/test | Blocked | `npm install --no-audit --no-fund` timed out in this environment. Dependencies are not installed, so the Vite production build and Vitest/Playwright suites could not be executed. |
| npm dependency audit | Not run | Requires a successful install and generated package lock. |
| Live HIBP request | Not run | The password checker integration was tested with a mocked response. |

## Release blockers before a production security service

1. On a network-enabled development machine, generate and commit `package-lock.json`; run `npm ci`, `npm run check`, `npm run test:e2e`, and `npm audit --audit-level=high`.
2. Implement the Node.js API, PostgreSQL persistence, real authentication, organization-scoped RBAC and object-level authorization.
3. Implement GitHub App installation and repository ownership verification; run scanners only against verified authorized asset IDs in isolated workers.
4. Implement approved HIBP account/domain/stealer-log integrations server-side. Domain and stealer-log access must be restricted to verified customer-owned domains and the relevant HIBP subscription. Keep API keys in a server-side secret manager.
5. Add verified notification contacts, abuse controls, email delivery, export authorization and immutable audit events.
6. Run SAST, DAST, dependency scanning, scanner redaction tests, cross-tenant authorization tests, backup/restore tests and an independent security review.

## Deployment classification

This release remains a **static frontend preview with fictional data**. It is suitable for UI review and a private preview after CI passes. It must not be represented as live breach monitoring or repository scanning, and must not receive real customer, credential or breach data until the production release gates above are satisfied.
