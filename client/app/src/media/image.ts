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
    // `from-image` applies the EXIF orientation to the pixels, so dropping EXIF does not turn photos sideways.
    const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
    return { width: bitmap.width, height: bitmap.height, source: bitmap, close: () => bitmap.close() };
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

export function isImageFile(file: Blob): boolean {
  return /^image\/(jpeg|png|webp|gif|bmp|heic|heif|avif)$/i.test(file.type);
}

/** File name for a re-encoded image: same stem, .jpg. */
export function imageName(name: string): string {
  const stem = name.replace(/\.[^.]*$/, '') || 'image';
  return `${stem}.jpg`;
}

export const DOCUMENT_HINT = 'Documents can carry author names and other metadata.';
