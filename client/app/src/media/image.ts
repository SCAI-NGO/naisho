// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Images are decoded and re-encoded before encryption (brief §4.2): the canvas carries pixels only, so EXIF, GPS,
// XMP, IPTC and embedded thumbnails do not survive. The byte-level check in jpeg.ts verifies it on every image.

import { hasMetadata, stripJpegMetadata } from './jpeg';

export const MAX_IMAGE_EDGE = 2560;
export const THUMBNAIL_EDGE = 320;
export const OUTPUT_TYPE = 'image/jpeg';

export interface Decoded {
  width: number;
  height: number;
  source: CanvasImageSource;
  close(): void;
}

export interface ImageCodec {
  decode(file: Blob): Promise<Decoded>;
  encode(source: CanvasImageSource, width: number, height: number, quality: number): Promise<Blob>;
}

export interface PreparedImage {
  image: Blob;
  thumbnail: Blob;
  width: number;
  height: number;
}

export function fit(width: number, height: number, maxEdge: number): { width: number; height: number } {
  const scale = Math.min(1, maxEdge / Math.max(width, height));
  return { width: Math.max(1, Math.round(width * scale)), height: Math.max(1, Math.round(height * scale)) };
}

export const browserCodec: ImageCodec = {
  async decode(file) {
    try {
      // `from-image` applies the EXIF orientation to the pixels, so dropping EXIF does not turn photos sideways.
      const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
      return { width: bitmap.width, height: bitmap.height, source: bitmap, close: () => bitmap.close() };
    } catch {
      // Formats createImageBitmap does not take from a Blob (SVG among them): decode through an <img>, which runs
      // no scripts and loads nothing else.
      const url = URL.createObjectURL(file);
      try {
        const img = new Image();
        img.src = url;
        await img.decode();
        if (!img.naturalWidth || !img.naturalHeight) throw new Error('no size');
        return { width: img.naturalWidth, height: img.naturalHeight, source: img, close: () => URL.revokeObjectURL(url) };
      } catch (e) {
        URL.revokeObjectURL(url);
        throw e;
      }
    }
  },
  async encode(source, width, height, quality) {
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('no canvas');
    ctx.fillStyle = '#ffffff'; // JPEG has no alpha: transparent areas become white, not black
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(source, 0, 0, width, height);
    const blob = await new Promise<Blob | null>((r) => canvas.toBlob(r, OUTPUT_TYPE, quality));
    canvas.width = canvas.height = 0;
    if (!blob) throw new Error('encoding failed');
    return blob;
  },
};

export function readBytes(blob: Blob): Promise<Uint8Array> {
  if (typeof blob.arrayBuffer === 'function') return blob.arrayBuffer().then((b) => new Uint8Array(b));
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(new Uint8Array(r.result as ArrayBuffer));
    r.onerror = () => reject(r.error);
    r.readAsArrayBuffer(blob);
  });
}

async function clean(blob: Blob): Promise<Blob> {
  const bytes = stripJpegMetadata(await readBytes(blob));
  if (hasMetadata(bytes)) throw new Error('metadata survived re-encoding');
  return new Blob([bytes as Uint8Array<ArrayBuffer>], { type: OUTPUT_TYPE });
}

export async function prepareImage(file: Blob, codec: ImageCodec = browserCodec): Promise<PreparedImage> {
  const decoded = await codec.decode(file);
  try {
    const full = fit(decoded.width, decoded.height, MAX_IMAGE_EDGE);
    const thumb = fit(decoded.width, decoded.height, THUMBNAIL_EDGE);
    const [image, thumbnail] = await Promise.all([
      codec.encode(decoded.source, full.width, full.height, 0.86).then(clean),
      codec.encode(decoded.source, thumb.width, thumb.height, 0.7).then(clean),
    ]);
    return { image, thumbnail, ...full };
  } finally {
    decoded.close();
  }
}

/** A group avatar (0.2.0 spec §3): a centre square, 256 px, re-encoded (no metadata), at most 48 KiB. */
export const AVATAR_EDGE = 256;
export const MAX_AVATAR_BYTES = 48 * 1024;

export async function prepareAvatar(file: Blob, codec: ImageCodec = browserCodec): Promise<Blob> {
  const decoded = await codec.decode(file);
  try {
    const side = Math.min(decoded.width, decoded.height);
    // The centre square first (on a canvas of its own), then the codec scales and re-encodes it.
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = AVATAR_EDGE;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('no canvas');
    ctx.drawImage(decoded.source, (decoded.width - side) / 2, (decoded.height - side) / 2, side, side, 0, 0, AVATAR_EDGE, AVATAR_EDGE);
    try {
      for (const quality of [0.82, 0.7, 0.55, 0.4]) {
        const out = await codec.encode(canvas, AVATAR_EDGE, AVATAR_EDGE, quality).then(clean);
        if (out.size <= MAX_AVATAR_BYTES) return out;
      }
      throw new Error('avatar too large');
    } finally {
      canvas.width = canvas.height = 0;
    }
  } finally {
    decoded.close();
  }
}

const IMAGE_EXTENSION = /\.(jpe?g|jfif|png|apng|gif|webp|bmp|dib|heic|heics|heif|heifs|hif|avif|avifs|tiff?|dng|cr2|cr3|nef|nrw|arw|orf|rw2|raf|srw|pef|raw|svgz?|ico|jxl|jp2)$/i;
const FTYP_BRANDS = new Set(['heic', 'heix', 'hevc', 'hevx', 'heim', 'heis', 'hevm', 'hevs', 'mif1', 'msf1', 'mif2', 'avif', 'avis', 'crx ']);

/** True if the first bytes are those of an image format that can carry camera metadata (EXIF, GPS, XMP). */
export function hasImageSignature(b: Uint8Array): boolean {
  const at = (i: number, ...bytes: number[]) => bytes.every((x, k) => b[i + k] === x);
  const text = (i: number, s: string) => at(i, ...Array.from(s, (c) => c.charCodeAt(0)));
  return (
    at(0, 0xff, 0xd8, 0xff) || // JPEG
    at(0, 0x89, 0x50, 0x4e, 0x47) || // PNG
    text(0, 'GIF8') ||
    (text(0, 'RIFF') && text(8, 'WEBP')) ||
    text(0, 'BM') ||
    at(0, 0x49, 0x49, 0x2a, 0x00) || // TIFF little-endian (also DNG and most camera raw formats)
    at(0, 0x4d, 0x4d, 0x00, 0x2a) || // TIFF big-endian
    at(0, 0x49, 0x49, 0x2b, 0x00) || // BigTIFF
    at(0, 0x4d, 0x4d, 0x00, 0x2b) ||
    at(0, 0x49, 0x49, 0x55, 0x00) || // Panasonic RW2
    text(0, 'FUJIFILMCCD-RAW') ||
    at(0, 0xff, 0x0a) || // JPEG XL codestream
    at(0, 0x00, 0x00, 0x00, 0x0c, 0x4a, 0x58, 0x4c, 0x20) || // JPEG XL container
    at(0, 0x00, 0x00, 0x00, 0x0c, 0x6a, 0x50, 0x20, 0x20) || // JPEG 2000
    (text(4, 'ftyp') && FTYP_BRANDS.has(String.fromCharCode(b[8] ?? 0, b[9] ?? 0, b[10] ?? 0, b[11] ?? 0))) // HEIC/HEIF/AVIF/CR3
  );
}

/**
 * True if the file must be treated as an image: re-encoded without metadata, or not sent at all. Decided by the
 * declared type, the name and the file's first bytes, so an image the system did not label is never sent as is.
 */
export async function isImageFile(file: Blob): Promise<boolean> {
  if (/^image\//i.test(file.type)) return true;
  if (file instanceof File && IMAGE_EXTENSION.test(file.name)) return true;
  return hasImageSignature(await readBytes(file.slice(0, 32)));
}

/** File name for a re-encoded image: same stem, .jpg. */
export function imageName(name: string): string {
  const stem = name.replace(/\.[^.]*$/, '') || 'image';
  return `${stem}.jpg`;
}

export const DOCUMENT_HINT = 'Files are sent exactly as they are. Documents can carry author names, location data and other metadata.';
