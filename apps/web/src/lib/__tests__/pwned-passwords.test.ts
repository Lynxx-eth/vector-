import { describe, it, expect, vi } from 'vitest';
import { checkPasswordExposure } from '../pwned-passwords';

describe('pwned-passwords', () => {
  it('returns zero for unknown password', async () => {
    global.fetch = vi.fn().mockResolvedValue({
      text: () => Promise.resolve('ABCDE:1\n'),
    });
    const result = await checkPasswordExposure('unknownpassword');
    expect(result.count).toBe(0);
  });
});
