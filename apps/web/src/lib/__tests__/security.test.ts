import { describe, expect, it } from 'vitest';
import { isValidOrganizationDomain, isValidOwnerName, isValidRepositoryUrl, safeCsvCell } from '../security';

describe('authorized asset input validation', () => {
  it('accepts an HTTPS GitHub repository URL', () => {
    expect(isValidRepositoryUrl('https://github.com/example-org/private-repo')).toBe(true);
  });

  it('rejects non-GitHub hosts, HTTP, credentials and nested paths', () => {
    expect(isValidRepositoryUrl('https://github.com.evil.test/org/repo')).toBe(false);
    expect(isValidRepositoryUrl('http://github.com/org/repo')).toBe(false);
    expect(isValidRepositoryUrl('https://user:pass@github.com/org/repo')).toBe(false);
    expect(isValidRepositoryUrl('https://github.com/org/repo/tree/main')).toBe(false);
    expect(isValidRepositoryUrl('https://github.com:8443/org/repo')).toBe(false);
    expect(isValidRepositoryUrl('https://github.com/org/repo?tab=readme')).toBe(false);
    expect(isValidRepositoryUrl('https://github.com/org/repo#readme')).toBe(false);
  });

  it('validates an asset owner label and rejects control characters or excessive length', () => {
    expect(isValidOwnerName('Northstar Systems')).toBe(true);
    expect(isValidOwnerName('A')).toBe(false);
    expect(isValidOwnerName('Acme\nAdmin')).toBe(false);
    expect(isValidOwnerName('x'.repeat(121))).toBe(false);
  });

  it('accepts a syntactically valid organization domain', () => {
    expect(isValidOrganizationDomain('security.example.org')).toBe(true);
  });

  it('rejects demo-reserved domains and malformed hostnames', () => {
    expect(isValidOrganizationDomain('meridian.example')).toBe(false);
    expect(isValidOrganizationDomain('https://security.example.org')).toBe(false);
    expect(isValidOrganizationDomain('-invalid.example.org')).toBe(false);
    expect(isValidOrganizationDomain('evil.example.org/path')).toBe(false);
    expect(isValidOrganizationDomain('host.local')).toBe(false);
  });
});

describe('CSV cell safety', () => {
  it.each(['=1+1', '+SUM(A1:A2)', '-2+3', '@SUM(A1:A2)'])('neutralizes formula-leading value %s', (value) => {
    expect(safeCsvCell(value)).toBe(`"'${value}"`);
  });

  it('quotes commas and escapes embedded quotes', () => {
    expect(safeCsvCell('Northstar, "Research"')).toBe('"Northstar, ""Research"""');
  });

  it('removes control characters and normalizes whitespace', () => {
    expect(safeCsvCell('  safe\r\nvalue\t')).toBe('"safe value"');
  });

  it('handles nullish values', () => {
    expect(safeCsvCell(null)).toBe('""');
  });
});
