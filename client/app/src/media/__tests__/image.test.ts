// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { fit, imageName, isImageFile, prepareImage, readBytes, THUMBNAIL_EDGE, type ImageCodec } from '../image';
import { hasExif, hasMetadata, headerSegments, isJpeg, stripJpegMetadata } from '../jpeg';

function segment(marker: number, payload: number[]): number[] {
  const len = payload.length + 2;
  return [0xff, marker, len >> 8, len & 0xff, ...payload];
}

const ascii = (s: string) => Array.from(s, (c) => c.charCodeAt(0));
const u16 = (n: number) => [n >> 8, n & 0xff];
const u32 = (n: number) => [n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];

/** A big-endian TIFF block with IFD0 → GPS IFD holding latitude/longitude (52°31'N, 13°24'E). */
function exifWithGps(): number[] {
  const tiff: number[] = [...ascii('MM'), ...u16(42), ...u32(8)];
  // IFD0 at 8: one entry, GPSInfo (0x8825) → offset 26
  tiff.push(...u16(1), ...u16(0x8825), ...u16(4), ...u32(1), ...u32(26), ...u32(0));
  // GPS IFD at 26: LatitudeRef, Latitude, LongitudeRef, Longitude
  const rationalsAt = 26 + 2 + 4 * 12 + 4;
  tiff.push(
    ...u16(4),
    ...u16(1), ...u16(2), ...u32(2), ...ascii('N'), 0, 0, 0,
    ...u16(2), ...u16(5), ...u32(3), ...u32(rationalsAt),
    ...u16(3), ...u16(2), ...u32(2), ...ascii('E'), 0, 0, 0,
    ...u16(4), ...u16(5), ...u32(3), ...u32(rationalsAt + 24),
    ...u32(0),
  );
  for (const [d, m, s] of [[52, 31, 0], [13, 24, 0]]) tiff.push(...u32(d!), ...u32(1), ...u32(m!), ...u32(1), ...u32(s!), ...u32(1));
  return [...ascii('Exif'), 0, 0, ...tiff];
}

function jpegWithGps(): Uint8Array {
  const bytes = [
    0xff, 0xd8,
    ...segment(0xe0, [...ascii('JFIF'), 0, 1, 1, 0, 0, 1, 0, 1, 0, 0]),
    ...segment(0xe1, exifWithGps()),
    ...segment(0xe1, [...ascii('http://ns.adobe.com/xap/1.0/'), 0, ...ascii('<x:xmpmeta/>')]),
    ...segment(0xed, [...ascii('Photoshop 3.0'), 0, 1, 2, 3]),
    ...segment(0xfe, ascii('taken at the safe house')),
    ...segment(0xdb, [0, ...new Array(64).fill(1)]),
    ...segment(0xc0, [8, 0, 1, 0, 1, 1, 1, 0x11, 0]),
    ...segment(0xda, [1, 1, 0, 0, 0x3f, 0]),
    0x12, 0x34, 0xff, 0x00, 0x56,
    0xff, 0xd9,
  ];
  return new Uint8Array(bytes);
}

describe('JPEG metadata', () => {
  it('finds the Exif/GPS, XMP, IPTC and comment segments in the fixture', () => {
    const jpeg = jpegWithGps();
    expect(isJpeg(jpeg)).toBe(true);
    expect(hasExif(jpeg)).toBe(true);
    expect(hasMetadata(jpeg)).toBe(true);
    expect(headerSegments(jpeg).map((s) => s.marker)).toEqual([0xe0, 0xe1, 0xe1, 0xed, 0xfe, 0xdb, 0xc0]);
  });

  it('strips every APP1/Exif segment and the GPS data with it', () => {
    const clean = stripJpegMetadata(jpegWithGps());
    expect(hasExif(clean)).toBe(false);
    expect(hasMetadata(clean)).toBe(false);
    const segments = headerSegments(clean);
    expect(segments.some((s) => s.marker === 0xe1)).toBe(false);
    expect(segments.map((s) => s.marker)).toEqual([0xe0, 0xdb, 0xc0]);
    const text = String.fromCharCode(...clean);
    expect(text).not.toContain('Exif');
    expect(text).not.toContain('safe house');
    expect(text).not.toContain('xmpmeta');
  });

  it('leaves the image data untouched', () => {
    const original = jpegWithGps();
    const clean = stripJpegMetadata(original);
    const tail = (b: Uint8Array) => Array.from(b.subarray(b.length - 7));
    expect(tail(clean)).toEqual(tail(original));
    expect(clean[0]).toBe(0xff);
    expect(clean[1]).toBe(0xd8);
  });

  it('returns a clean JPEG unchanged', () => {
    const clean = stripJpegMetadata(jpegWithGps());
    expect(stripJpegMetadata(clean)).toBe(clean);
  });

  it('rejects malformed files', () => {
    expect(() => headerSegments(new Uint8Array([0xff, 0xd8, 0x00, 0x01]))).toThrow();
    expect(() => headerSegments(new Uint8Array([0x89, 0x50, 0x4e, 0x47]))).toThrow();
    expect(() => headerSegments(new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0xff, 0xff]))).toThrow();
  });
});

describe('image pipeline', () => {
  // A codec whose "encoder" behaves like a careless one that copies the original's metadata: the pipeline must
  // still deliver clean JPEGs.
  const leakyCodec = (width: number, height: number, calls: Array<[number, number]>): ImageCodec => ({
    async decode() {
      return { width, height, source: {} as CanvasImageSource, close: () => undefined };
    },
    async encode(_s, w, h) {
      calls.push([w, h]);
      return new Blob([jpegWithGps() as Uint8Array<ArrayBuffer>], { type: 'image/jpeg' });
    },
  });

  it('re-encodes, strips metadata and makes a thumbnail of at most 320 px', async () => {
    const calls: Array<[number, number]> = [];
    const out = await prepareImage(new Blob([jpegWithGps() as Uint8Array<ArrayBuffer>], { type: 'image/jpeg' }), leakyCodec(4032, 3024, calls));
    expect(calls).toEqual([
      [2560, 1920],
      [320, 240],
    ]);
    for (const blob of [out.image, out.thumbnail]) {
      const bytes = await readBytes(blob);
      expect(hasExif(bytes)).toBe(false);
      expect(hasMetadata(bytes)).toBe(false);
      expect(blob.type).toBe('image/jpeg');
    }
  });

  it('fits images within the bounds without upscaling', () => {
    expect(fit(100, 50, THUMBNAIL_EDGE)).toEqual({ width: 100, height: 50 });
    expect(fit(1000, 4000, THUMBNAIL_EDGE)).toEqual({ width: 80, height: 320 });
    expect(fit(1, 100_000, THUMBNAIL_EDGE)).toEqual({ width: 1, height: 320 });
  });

  it('fails rather than sending an undecodable image', async () => {
    const broken: ImageCodec = {
      decode: () => Promise.reject(new Error('cannot decode')),
      encode: () => Promise.reject(new Error('unused')),
    };
    await expect(prepareImage(new Blob(['x'], { type: 'image/jpeg' }), broken)).rejects.toThrow();
  });

  it('recognises images by type, name and content, and renames them to .jpg', async () => {
    expect(await isImageFile(new File([''], 'a.png', { type: 'image/png' }))).toBe(true);
    expect(await isImageFile(new File([''], 'a.svg', { type: 'image/svg+xml' }))).toBe(true);
    expect(await isImageFile(new File([''], 'x', { type: 'image/x-adobe-dng' }))).toBe(true);
    expect(await isImageFile(new File([''], 'IMG_1.HEIC'))).toBe(true);
    expect(await isImageFile(new File(['%PDF-1.7'], 'a.pdf', { type: 'application/pdf' }))).toBe(false);
    expect(await isImageFile(new File(['hello'], 'notes.txt', { type: 'text/plain' }))).toBe(false);
    // Unlabelled or mislabelled images, recognised by their first bytes (audit finding 3).
    const unlabelled = (bytes: number[]) => isImageFile(new File([new Uint8Array(bytes)], 'upload', { type: 'application/octet-stream' }));
    const pad = (b: number[]) => [...b, ...new Array(24).fill(0)];
    expect(await unlabelled(Array.from(jpegWithGps()))).toBe(true);
    expect(await unlabelled(pad([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe(true);
    expect(await unlabelled(pad(ascii('GIF89a')))).toBe(true);
    expect(await unlabelled(pad([...ascii('RIFF'), 0, 0, 0, 0, ...ascii('WEBP')]))).toBe(true);
    expect(await unlabelled(pad(ascii('BM')))).toBe(true);
    expect(await unlabelled(pad([0x49, 0x49, 0x2a, 0x00]))).toBe(true); // TIFF / DNG
    expect(await unlabelled(pad([0x4d, 0x4d, 0x00, 0x2a]))).toBe(true);
    for (const brand of ['heic', 'mif1', 'avif'])
      expect(await unlabelled(pad([0, 0, 0, 0x18, ...ascii('ftyp'), ...ascii(brand)]))).toBe(true);
    expect(await unlabelled(pad([0, 0, 0, 0x18, ...ascii('ftyp'), ...ascii('isom')]))).toBe(false); // MP4 video
    expect(await unlabelled(pad(ascii('PK')))).toBe(false);
    expect(imageName('IMG_2041.HEIC')).toBe('IMG_2041.jpg');
    expect(imageName('.hidden')).toBe('image.jpg');
  });
});
