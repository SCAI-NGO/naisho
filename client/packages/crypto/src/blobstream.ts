// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Attachment encryption (spec §10.1): libsodium secretstream (XChaCha20-Poly1305) over 64 KiB plaintext chunks.
//
//   ciphertext = header(24) ‖ push(chunk 1) ‖ … ‖ push(chunk n, TAG_FINAL)
//   plaintext  = u64be(contentLength) ‖ content ‖ zero padding
//
// Every chunk but the last holds exactly 64 KiB, so the reader can frame the stream without hints. The padding sits
// inside the stream after the content, so it is authenticated, and TAG_FINAL catches truncation. The plaintext stream
// is padded to its Padmé size, so the ciphertext size is a function of the Padmé bucket alone. Everything streams: neither direction holds more than
// one chunk of plaintext.

import type { Bytes } from './bytes.js';
import { padme } from './padding.js';
import { na } from './sodium.js';

export const CHUNK = 64 * 1024;
const ABYTES = 17;
const HEADER = 24;
const LEN = 8;
const TAG_MESSAGE = 0;
const TAG_FINAL = 3;

const cipherSize = (plain: number): number => HEADER + plain + ABYTES * Math.max(1, Math.ceil(plain / CHUNK));

/** Plaintext stream length (length prefix + content + padding): the Padmé bucket of prefix + content. */
const paddedPlainSize = (size: number): number => padme(LEN + size);

/** Ciphertext size of a blob with `size` content bytes. */
export function encryptedSize(size: number): number {
  return cipherSize(paddedPlainSize(size));
}

/** Re-chunks a byte stream into pieces of exactly `size` bytes (the last may be shorter). */
export async function* rechunk(source: AsyncIterable<Bytes>, size: number): AsyncGenerator<Bytes> {
  let buf = new Uint8Array(size);
  let fill = 0;
  for await (const part of source) {
    let off = 0;
    while (off < part.length) {
      const n = Math.min(size - fill, part.length - off);
      buf.set(part.subarray(off, off + n), fill);
      fill += n;
      off += n;
      if (fill === size) {
        yield buf;
        buf = new Uint8Array(size);
        fill = 0;
      }
    }
  }
  if (fill > 0) yield buf.subarray(0, fill);
}

export async function* streamOf(source: ReadableStream<Uint8Array> | Blob | Bytes): AsyncGenerator<Bytes> {
  if (source instanceof Uint8Array) {
    yield source;
    return;
  }
  const stream = source instanceof ReadableStream ? source : source.stream();
  const reader = stream.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      yield value;
    }
  } finally {
    reader.releaseLock();
  }
}

export interface EncryptedBlob {
  key: Bytes;
  /** Total ciphertext bytes (padded). */
  size: number;
  /** Ciphertext in order: the header, then one piece per secretstream chunk. */
  chunks: AsyncGenerator<Bytes>;
  /** SHA-256 of the content; available once `chunks` is exhausted. */
  sha256(): Bytes;
}

export function encryptBlob(source: AsyncIterable<Bytes>, size: number, key: Bytes = na().crypto_secretstream_xchacha20poly1305_keygen()): EncryptedBlob {
  const s = na();
  const plainTotal = paddedPlainSize(size);
  let digest: Bytes | undefined;

  async function* plaintext(): AsyncGenerator<Bytes> {
    const len = new Uint8Array(LEN);
    new DataView(len.buffer).setBigUint64(0, BigInt(size));
    yield len;
    const hash = s.crypto_hash_sha256_init();
    let seen = 0;
    for await (const part of source) {
      seen += part.length;
      if (seen > size) throw new Error('blob: more data than announced');
      s.crypto_hash_sha256_update(hash, part);
      yield part;
    }
    if (seen !== size) throw new Error('blob: less data than announced');
    digest = s.crypto_hash_sha256_final(hash);
    let pad = plainTotal - LEN - size;
    while (pad > 0) {
      const n = Math.min(pad, CHUNK);
      yield new Uint8Array(n);
      pad -= n;
    }
  }

  async function* run(): AsyncGenerator<Bytes> {
    const { state, header } = s.crypto_secretstream_xchacha20poly1305_init_push(key);
    yield header;
    let done = 0;
    for await (const chunk of rechunk(plaintext(), CHUNK)) {
      done += chunk.length;
      yield s.crypto_secretstream_xchacha20poly1305_push(state, chunk, null, done === plainTotal ? TAG_FINAL : TAG_MESSAGE);
    }
  }

  return {
    key,
    size: cipherSize(plainTotal),
    chunks: run(),
    sha256() {
      if (!digest) throw new Error('blob: not fully encrypted yet');
      return digest;
    },
  };
}

/** Decrypts a ciphertext stream (any piece sizes) and yields the content; throws on tampering or truncation. */
export async function* decryptBlob(key: Bytes, source: AsyncIterable<Bytes>, onDigest?: (sha256: Bytes) => void): AsyncGenerator<Bytes> {
  const s = na();
  const hash = s.crypto_hash_sha256_init();
  let state: ReturnType<typeof s.crypto_secretstream_xchacha20poly1305_init_pull> | undefined;
  let finished = false;
  let length = -1;
  let emitted = 0;

  let header: Bytes | undefined;
  async function* body(): AsyncGenerator<Bytes> {
    let h = new Uint8Array(0);
    for await (const p of source) {
      if (header) {
        yield p;
        continue;
      }
      const need = HEADER - h.length;
      const merged = new Uint8Array(h.length + Math.min(need, p.length));
      merged.set(h);
      merged.set(p.subarray(0, need), h.length);
      h = merged;
      if (h.length === HEADER) header = h;
      if (p.length > need) yield p.subarray(need);
    }
  }

  for await (const frame of rechunk(body(), CHUNK + ABYTES)) {
    if (finished) throw new Error('blob: data after the final chunk');
    state ??= s.crypto_secretstream_xchacha20poly1305_init_pull(header!, key);
    const r = s.crypto_secretstream_xchacha20poly1305_pull(state, frame, null);
    if (!r) throw new Error('blob: authentication failed');
    if (r.tag === TAG_FINAL) finished = true;
    else if (r.tag !== TAG_MESSAGE || r.message.length !== CHUNK) throw new Error('blob: malformed chunk');
    let m = r.message;
    if (length < 0) {
      if (m.length < LEN) throw new Error('blob: malformed');
      const l = new DataView(m.buffer, m.byteOffset, LEN).getBigUint64(0);
      if (l > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('blob: malformed');
      length = Number(l);
      m = m.subarray(LEN);
    }
    const take = Math.min(m.length, length - emitted);
    if (m.subarray(take).some((b) => b !== 0)) throw new Error('blob: non-zero padding');
    if (take > 0) {
      const out = m.slice(0, take);
      s.crypto_hash_sha256_update(hash, out);
      emitted += take;
      yield out;
    }
  }
  if (!finished || emitted !== length) throw new Error('blob: truncated');
  onDigest?.(s.crypto_hash_sha256_final(hash));
}
