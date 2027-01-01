/**
 * Privacy-preserving password exposure screening.
 * The full password and complete SHA-1 hash stay in this browser context.
 * Only the first five hash characters are sent to the public HIBP range API.
 * This checks whether the same password appears in the corpus; it does not
 * associate a password with an email address or prove account compromise.
 */
export type PasswordExposureResult = {
  found: boolean;
  prevalence: number;
};

export function parsePwnedRangeResponse(responseText: string, hashSuffix: string): number {
  const target = hashSuffix.toUpperCase();
  if (!/^[A-F0-9]{35}$/.test(target)) {
    throw new Error('The password hash suffix is invalid.');
  }

  for (const line of responseText.split(/\r?\n/)) {
    const separator = line.indexOf(':');
    if (separator < 0) continue;
    const suffix = line.slice(0, separator).trim().toUpperCase();
    if (suffix !== target) continue;
    const prevalence = Number.parseInt(line.slice(separator + 1).trim(), 10);
    return Number.isSafeInteger(prevalence) && prevalence > 0 ? prevalence : 0;
  }
  return 0;
}

export async function checkPwnedPassword(password: string): Promise<PasswordExposureResult> {
  if (password.length === 0) throw new Error('Enter a password to check.');
  if (!globalThis.crypto?.subtle) {
    throw new Error('Secure browser cryptography is unavailable. Open this page over HTTPS and try again.');
  }

  const digest = await globalThis.crypto.subtle.digest(
    'SHA-1',
    new TextEncoder().encode(password),
  );
  const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    method: 'GET',
    mode: 'cors',
    credentials: 'omit',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    headers: { 'Add-Padding': 'true' },
    signal: AbortSignal.timeout(12000),
  });

  if (!response.ok) {
    throw new Error(response.status === 429
      ? 'The password screening service is rate-limiting requests. Try again shortly.'
      : 'The password screening service is temporarily unavailable. Try again later.');
  }

  const responseText = await response.text();
  const prevalence = parsePwnedRangeResponse(responseText, suffix);
  return { found: prevalence > 0, prevalence };
}
