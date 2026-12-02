// SPDX-License-Identifier: AGPL-3.0-or-later

import { beforeAll, describe, expect, it } from 'vitest';
import { open, seal } from '../src/aead.js';
import { CHUNK, decryptBlob, encryptBlob, encryptedSize } from '../src/blobstream.js';
import { b64url, equal, fromB64url, utf8 } from '../src/bytes.js';
import { base32Decode, base32Encode, decodeCode, encodeCode, parseInviteCode } from '../src/codes.js';
import { hkdf } from '../src/kdf.js';
import { BUCKETS, padBucket, padme, unpadBucket } from '../src/padding.js';
import { safetyCode } from '../src/safety.js';
import { randomBytes, ready } from '../src/sodium.js';
import { rewrapOuter, unwrapMk, wrapMk } from '../src/wrap.js';

beforeAll(async () => {
  await ready();
});

const acct = b64url(new Uint8Array(16).fill(1));
const dev = b64url(new Uint8Array(16).fill(2));

describe('kdf and aead', () => {
  it('matches the RFC 5869 test vector 1', async () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = Uint8Array.from({ length: 13 }, (_, i) => i);
    const info = Uint8Array.from({ length: 10 }, (_, i) => 0xf0 + i);
    const okm = await hkdf(ikm, info, salt, 42);
    expect(Buffer.from(okm).toString('hex')).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    );
  });

  it('seals and opens; wrong key or ad fails', () => {
    const k = randomBytes(32);
    const ct = seal(k, utf8('hi'), utf8('ad'));
    expect(open(k, ct, utf8('ad'))).toEqual(utf8('hi'));
    expect(() => open(randomBytes(32), ct, utf8('ad'))).toThrow();
    expect(() => open(k, ct, utf8('other'))).toThrow();
  });
});

describe('MK wrap', () => {
  it('round-trips and fails with any wrong input (property test)', async () => {
    for (let i = 0; i < 20; i++) {
      const mk = randomBytes(32);
      const ds = randomBytes(32);
      const ek = randomBytes(64);
      const w = await wrapMk(mk, ds, ek, acct, dev);
      expect(await unwrapMk(w, ds, ek, acct, dev)).toEqual(mk);
      await expect(unwrapMk(w, randomBytes(32), ek, acct, dev)).rejects.toThrow();
      await expect(unwrapMk(w, ds, randomBytes(64), acct, dev)).rejects.toThrow();
      await expect(unwrapMk(w, ds, ek, acct, b64url(randomBytes(16)))).rejects.toThrow();
      await expect(unwrapMk(w, ds, ek, b64url(randomBytes(16)), dev)).rejects.toThrow();
      const flipped = w.slice();
      flipped[30 + (i % 40)]! ^= 1;
      await expect(unwrapMk(flipped, ds, ek, acct, dev)).rejects.toThrow();
    }
  });

  it('rewraps the outer layer for a new password', async () => {
    const mk = randomBytes(32);
    const ds = randomBytes(32);
    const oldEk = randomBytes(64);
    const newEk = randomBytes(64);
    const w = await wrapMk(mk, ds, oldEk, acct, dev);
    const w2 = await rewrapOuter(w, oldEk, newEk, acct, dev);
    expect(await unwrapMk(w2, ds, newEk, acct, dev)).toEqual(mk);
    await expect(unwrapMk(w2, ds, oldEk, acct, dev)).rejects.toThrow();
  });
});

describe('codes', () => {
  it('base32 round-trips any length', () => {
    for (let n = 0; n < 70; n++) {
      const b = randomBytes(n);
      expect(base32Decode(base32Encode(b))).toEqual(b);
    }
  });

  it('round-trips, groups in fives and tolerates case, spacing and look-alikes', () => {
    const payload = randomBytes(33);
    const code = encodeCode('naisho-link', payload);
    expect(code).toMatch(/^naisho-link:([0-9A-HJKMNP-TV-Z]{5}-)*[0-9A-HJKMNP-TV-Z]{1,5}$/);
    expect(decodeCode('naisho-link', code)).toEqual(payload);
    const body = code.slice('naisho-link:'.length);
    const messy = ' naisho-link: ' + body.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'l') + '\n';
    expect(decodeCode('naisho-link', messy)).toEqual(payload);
    expect(decodeCode('naisho-link', code.slice('naisho-link:'.length))).toEqual(payload);
  });

  it('detects typos and the wrong kind of code', () => {
    const code = encodeCode('naisho-trust', randomBytes(40));
    expect(() => decodeCode('naisho-link', code)).toThrow(/wrong kind/);
    const body = code.slice('naisho-trust:'.length);
    let detected = 0;
    for (let i = 0; i < body.length; i++) {
      if (body[i] === '-') continue;
      const swapped = body.slice(0, i) + (body[i] === 'A' ? 'B' : 'A') + body.slice(i + 1);
      try {
        decodeCode('naisho-trust', swapped);
      } catch {
        detected++;
      }
    }
    expect(detected).toBe(body.replace(/-/g, '').length);
  });

  it('parses invite codes', () => {
    const secret = b64url(randomBytes(32));
    expect(parseInviteCode(`  naisho-invite:https://naisho.example.org#${secret}\n`)).toEqual({
      instanceUrl: 'https://naisho.example.org',
      secret,
    });
    expect(parseInviteCode(`naisho-invite:https://example.org/chat/#${secret}`).instanceUrl).toBe('https://example.org/chat');
    expect(() => parseInviteCode(`naisho-invite:http://example.org#${secret}`)).toThrow(/https/);
    expect(() => parseInviteCode(`naisho-invite:https://example.org#abc`)).toThrow();
    expect(() => parseInviteCode(`naisho-trust:https://example.org#${secret}`)).toThrow();
  });
});

describe('padding', () => {
  it('pads envelopes to buckets', () => {
    for (const n of [0, 1, 511, 512, 2047, 9000, 262143]) {
      const d = randomBytes(n);
      const p = padBucket(d);
      expect(BUCKETS).toContain(p.length);
      expect(unpadBucket(p)).toEqual(d);
    }
    expect(() => padBucket(new Uint8Array(262144))).toThrow();
  });

  it('computes Padmé sizes', () => {
    expect(padme(0)).toBe(0);
    expect(padme(100)).toBe(104);
    expect(padme(1000)).toBe(1024);
    for (let i = 0; i < 1000; i++) {
      const n = Math.floor(Math.random() * 300_000_000);
      const p = padme(n);
      expect(p).toBeGreaterThanOrEqual(n);
      expect(p - n).toBeLessThanOrEqual(n * 0.12 + 2);
    }
  });
});

async function collect(it: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for await (const p of it) parts.push(p.slice());
  return Uint8Array.from(Buffer.concat(parts));
}

async function* pieces(data: Uint8Array, size: number) {
  for (let i = 0; i < data.length; i += size) yield data.subarray(i, i + size);
}

describe('blob stream', () => {
  it('round-trips byte-identical at awkward sizes and pads to Padmé', async () => {
    for (const n of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5, 1_000_000]) {
      const data = randomBytes(n);
      const enc = encryptBlob(pieces(data, 7000), n);
      const ct = await collect(enc.chunks);
      expect(ct.length).toBe(encryptedSize(n));
      expect(ct.length).toBe(enc.size);
      let digest: Uint8Array | undefined;
      const pt = await collect(decryptBlob(enc.key, pieces(ct, 1 << 20), (d) => (digest = d)));
      expect(equal(pt, data)).toBe(true);
      expect(digest).toEqual(enc.sha256());
    }
  });

  it('detects tampering, truncation and extension', async () => {
    const data = randomBytes(200_000);
    const enc = encryptBlob(pieces(data, 1 << 16), data.length);
    const ct = await collect(enc.chunks);
    const bad = ct.slice();
    bad[100]! ^= 1;
    await expect(collect(decryptBlob(enc.key, pieces(bad, 4096)))).rejects.toThrow();
    await expect(collect(decryptBlob(enc.key, pieces(ct.subarray(0, ct.length - 1), 4096)))).rejects.toThrow();
    // Cut at a chunk boundary: every remaining chunk authenticates, but the final one is missing.
    await expect(collect(decryptBlob(enc.key, pieces(ct.subarray(0, 24 + 2 * (CHUNK + 17)), 4096)))).rejects.toThrow();
    await expect(collect(decryptBlob(enc.key, pieces(Uint8Array.from([...ct, 0]), 4096)))).rejects.toThrow();
    await expect(collect(decryptBlob(randomBytes(32), pieces(ct, 4096)))).rejects.toThrow();
  });

  it('streams 200 MB without holding it', async () => {
    const size = 200 * 1024 * 1024;
    const seed = randomBytes(1 << 20);
    async function* source() {
      for (let i = 0; i < size / seed.length; i++) {
        seed[0] = i & 0xff;
        yield seed;
      }
    }
    const enc = encryptBlob(source(), size);
    let out = 0;
    let digest: Uint8Array | undefined;
    for await (const p of decryptBlob(enc.key, enc.chunks, (d) => (digest = d))) out += p.length;
    expect(out).toBe(size);
    expect(digest).toEqual(enc.sha256());
  }, 120_000);
});

describe('safety code', () => {
  it('is symmetric and has 6 groups of 5 digits', () => {
    const a = randomBytes(32);
    const b = randomBytes(32);
    expect(safetyCode(a, b)).toBe(safetyCode(b, a));
    expect(safetyCode(a, b)).toMatch(/^\d{5}( \d{5}){5}$/);
    expect(safetyCode(a, b)).not.toBe(safetyCode(a, randomBytes(32)));
  });
});

describe('bytes', () => {
  it('base64url round-trips', () => {
    for (let n = 0; n < 40; n++) {
      const b = randomBytes(n);
      expect(fromB64url(b64url(b))).toEqual(b);
      expect(b64url(b)).toBe(Buffer.from(b).toString('base64url'));
    }
  });
});
