/**
 * Client-side validation and export-safety helpers.
 * These checks improve UX and reduce accidental unsafe output; the API must
 * independently validate and authorize every request.
 */
export function isValidRepositoryUrl(value: string): boolean {
  try {
    const url = new URL(value.trim());
    return url.protocol === 'https:'
      && url.hostname.toLowerCase() === 'github.com'
      && !url.username
      && !url.password
      && !url.search
      && !url.hash
      && (!url.port || url.port === '443')
      && /^\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/?$/.test(url.pathname);
  } catch {
    return false;
  }
}

export function isValidOrganizationDomain(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  if (normalized.length > 253 || /\s/.test(normalized)) return false;
  if ([ '.example', '.test', '.invalid', '.localhost', '.local' ].some((suffix) => normalized.endsWith(suffix))) return false;
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(normalized);
}


export function isValidOwnerName(value: string): boolean {
  const normalized = value.trim();
  return normalized.length >= 2
    && normalized.length <= 120
    && !/[\u0000-\u001f\u007f]/.test(normalized);
}

/** Quote a single CSV cell and neutralize spreadsheet formula prefixes. */
export function safeCsvCell(value: unknown): string {
  const normalized = String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const safe = /^[=+\-@]/.test(normalized) ? `'${normalized}` : normalized;
  return `"${safe.replace(/"/g, '""')}"`;
}
