import { describe, it, expect } from 'vitest';
import { isValidEmail, isValidRepoUrl } from '../security';

describe('security', () => {
  it('validates emails', () => {
    expect(isValidEmail('test@example.com')).toBe(true);
    expect(isValidEmail('invalid')).toBe(false);
  });

  it('validates repo urls', () => {
    expect(isValidRepoUrl('https://github.com/user/repo')).toBe(true);
    expect(isValidRepoUrl('https://example.com')).toBe(false);
  });
});
