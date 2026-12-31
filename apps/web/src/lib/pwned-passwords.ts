export async function checkPasswordExposure(password: string): Promise<{ count: number; sha1: string }> {
  const encoder = new TextEncoder();
  const data = encoder.encode(password);
  const hashBuffer = await crypto.subtle.digest('SHA-1', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const prefix = hashHex.slice(0, 5);
  const suffix = hashHex.slice(5);

  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  const text = await res.text();
  const lines = text.split('\n');
  for (const line of lines) {
    const [suf, count] = line.split(':');
    if (suf === suffix) {
      return { count: parseInt(count, 10), sha1: hashHex };
    }
  }
  return { count: 0, sha1: hashHex };
}
