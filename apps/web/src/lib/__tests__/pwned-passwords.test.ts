import { afterEach, describe, expect, it, vi } from 'vitest';
import { checkPwnedPassword, parsePwnedRangeResponse } from '../pwned-passwords';

const targetSuffix = '0018A45C4D1DEF81644B54AB7F969B88D65';

describe('parsePwnedRangeResponse', () => {
  it('returns the prevalence count for a matching hash suffix', () => {
    expect(parsePwnedRangeResponse(`${targetSuffix}:42\nABCDEF0123456789ABCDEF0123456789ABC:1`, targetSuffix)).toBe(42);
  });

  it('ignores padded zero-count records', () => {
    expect(parsePwnedRangeResponse(`${targetSuffix}:0\nABCDEF0123456789ABCDEF0123456789ABC:0`, targetSuffix)).toBe(0);
  });

  it('returns zero when the suffix is absent', () => {
    expect(parsePwnedRangeResponse('ABCDEF0123456789ABCDEF0123456789ABC:9', targetSuffix)).toBe(0);
  });

  it('matches suffixes case-insensitively', () => {
    expect(parsePwnedRangeResponse(`${targetSuffix.toLowerCase()}:3`, targetSuffix)).toBe(3);
  });

  it('rejects malformed target suffixes', () => {
    expect(() => parsePwnedRangeResponse('bad:1', 'not-a-hash')).toThrow('invalid');
  });
});

describe('checkPwnedPassword', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('sends only the five-character hash prefix and compares the result locally', async () => {
    const fullHash = '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8';
    const bytes = Uint8Array.from(fullHash.match(/.{2}/g)!, (pair) => Number.parseInt(pair, 16));
    vi.stubGlobal('crypto', { subtle: { digest: vi.fn().mockResolvedValue(bytes.buffer) } });
    const fetchMock = vi.fn(async () => new Response('1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\nAAAAA:0', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    const result = await checkPwnedPassword('sample password never sent to the service');

    expect(result).toEqual({ found: true, prevalence: 42 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, options] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('https://api.pwnedpasswords.com/range/5BAA6');
    expect(url).not.toContain('sample password');
    expect(options.headers).toEqual({ 'Add-Padding': 'true' });
    expect(options.credentials).toBe('omit');
    expect(options.referrerPolicy).toBe('no-referrer');
  });
});
