# Password exposure screening — v0.4.0

## What the feature does

An account owner (or a person with documented authorization) can enter a password into the Breach Intelligence screen and check whether that exact password appears in the Have I Been Pwned (HIBP) Pwned Passwords corpus.

The browser:

1. Receives the password only in the password input and transient component state.
2. Computes a SHA-1 digest locally using the Web Crypto API. SHA-1 is used only because it is the compatibility format of this lookup service; it is not used to store passwords or authenticate users.
3. Sends only the first five hexadecimal characters of the hash to `https://api.pwnedpasswords.com/range/{prefix}`.
4. Requests response padding using `Add-Padding: true`.
5. Compares the remaining hash suffix against the returned response in the browser.
6. Displays the prevalence count, if a match exists, and clears the password input and authorization checkbox.

The app does not send the password, complete hash, response body, or account identifier to its own backend. It does not persist the password or response in local storage, IndexedDB, logs, analytics, or CSV exports.

## What the feature does not do

- It does not retrieve plaintext passwords from a breach.
- It does not crack password hashes.
- It does not determine which email address used a matched password.
- It does not prove an account was compromised.
- It does not scan arbitrary email/password pairs, import password dumps, or run bulk credential checks.

A positive result means that the same password string appears in the corpus. It is a reason to stop using that password, replace it anywhere it was reused, and enable MFA. A negative result is not proof that a password is safe or has never been exposed.

## HIBP account and stealer-log intelligence

HIBP's breached-account API returns breach metadata for an individual email address and requires an API key. Its documentation explicitly says there are no API endpoints that return a user's password. Domain search and stealer-log endpoints require verified domains; stealer-log search is Pro-only. Those endpoints return domain/email metadata for verified domain owners, not passwords. For example, HIBP's stealer-log lookups can return websites associated with an email address, or email identities associated with a verified website domain; these endpoints are Pro-only and require the relevant domains to be verified in the HIBP account. Any future integration must be limited to verified customer-owned domains and comply with HIBP's subscription and acceptable-use terms.

## Release safeguards

- Password checks are user initiated and require an ownership/authorization confirmation.
- The input is `type=password`, has autocomplete disabled, and is cleared after every attempted check.
- Fetch uses HTTPS, `credentials: omit`, `cache: no-store`, and `referrerPolicy: no-referrer`.
- No full hash or password is sent to the Exposure Intelligence API.
- Findings CSV schema has no password, password-hash, token, or raw-evidence field.
- Do not add password checks to a batch job or connect an email field to a password value.

## References

- HIBP API documentation: https://haveibeenpwned.com/API/v3
- Pwned Passwords: https://haveibeenpwned.com/Passwords
