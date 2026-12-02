// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Byte-level JPEG metadata handling. Re-encoding through a canvas already drops EXIF; this is the second, checkable
// line: it walks the marker segments up to the image data and removes every APPn (except the JFIF APP0) and comment.

export interface Segment {
  marker: number; // 0xE1 for APP1, …
  offset: number;
  length: number; // including the two marker bytes
  label: string; // e.g. "Exif", "http://ns.adobe.com/xap/1.0/", "JFIF"
}

const SOI = 0xd8;
const SOS = 0xda;
const EOI = 0xd9;
const COM = 0xfe;

export function isJpeg(bytes: Uint8Array): boolean {
  return bytes.length > 3 && bytes[0] === 0xff && bytes[1] === SOI;
}

/** The header segments before the image data (SOS). Throws on a malformed file. */
export function headerSegments(bytes: Uint8Array): Segment[] {
  if (!isJpeg(bytes)) throw new Error('not a JPEG');
  const out: Segment[] = [];
  let i = 2;
  let complete = false;
  while (i + 4 <= bytes.length) {
    if (bytes[i] !== 0xff) throw new Error('malformed JPEG');
    const marker = bytes[i + 1]!;
    if (marker === 0xff) {
      i++; // fill byte
      continue;
    }
    if (marker === SOS || marker === EOI) {
      complete = true;
      break;
    }
    if (marker >= 0xd0 && marker <= 0xd7) {
      i += 2;
      continue;
    }
    const len = (bytes[i + 2]! << 8) | bytes[i + 3]!;
    if (len < 2 || i + 2 + len > bytes.length) throw new Error('malformed JPEG');
    let label = '';
    for (let j = i + 4; j < i + 2 + len && j < i + 4 + 40 && bytes[j] !== 0; j++) label += String.fromCharCode(bytes[j]!);
    out.push({ marker, offset: i, length: len + 2, label });
    i += 2 + len;
  }
  if (!complete) throw new Error('malformed JPEG'); // never reached the image data: refuse rather than guess
  return out;
}

function isMetadata(s: Segment): boolean {
  if (s.marker === COM) return true;
  if (s.marker >= 0xe1 && s.marker <= 0xef) return true; // APP1 (Exif, XMP) … APP15, incl. APP13 IPTC
  return s.marker === 0xe0 && s.label !== 'JFIF'; // APP0 other than JFIF (e.g. JFXX thumbnails)
}

export function hasMetadata(bytes: Uint8Array): boolean {
  return headerSegments(bytes).some(isMetadata);
}

export function hasExif(bytes: Uint8Array): boolean {
  return headerSegments(bytes).some((s) => s.marker === 0xe1 && s.label.startsWith('Exif'));
}

/** A copy of the JPEG without metadata segments. Image data is untouched. */
export function stripJpegMetadata(bytes: Uint8Array): Uint8Array {
  const drop = headerSegments(bytes).filter(isMetadata);
  if (drop.length === 0) return bytes;
  const parts: Uint8Array[] = [];
  let from = 0;
  for (const s of drop) {
    parts.push(bytes.subarray(from, s.offset));
    from = s.offset + s.length;
  }
  parts.push(bytes.subarray(from));
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}
