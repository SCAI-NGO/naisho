// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The camera, inside the app on every platform: frames via getUserMedia, nothing written to disk, no camera app,
// no gallery. Used for photos (CameraCapture) and QR codes (the scanner in Codes.tsx).

import { useEffect, useRef, useState, type RefObject } from 'react';
import { Button, ErrorLine } from './ui';

/** Streams the back camera into `video` while mounted. Returns an error text if there is no camera. */
export function useCamera(video: RefObject<HTMLVideoElement | null>, onReady?: () => void): string | null {
  const [error, setError] = useState<string | null>(null);
  const ready = useRef(onReady);
  ready.current = onReady;
  useEffect(() => {
    let stream: MediaStream | null = null;
    let stopped = false;
    (async () => {
      try {
        if (!navigator.mediaDevices?.getUserMedia) throw new Error('no camera');
        stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
        if (stopped || !video.current) return;
        video.current.srcObject = stream;
        await video.current.play();
        ready.current?.();
      } catch {
        if (!stopped) setError('The camera is not available.');
      }
    })();
    return () => {
      stopped = true;
      stream?.getTracks().forEach((t) => t.stop());
      if (video.current) video.current.srcObject = null;
    };
  }, [video]);
  return error;
}

/** Takes one photo in the app. The JPEG goes to `onPhoto` (which re-encodes it like every other image). */
export function CameraCapture({ onPhoto, onClose }: { onPhoto: (photo: File) => void; onClose: () => void }) {
  const video = useRef<HTMLVideoElement>(null);
  const [live, setLive] = useState(false);
  const error = useCamera(video, () => setLive(true));

  const shoot = () => {
    const v = video.current;
    if (!v?.videoWidth) return;
    const canvas = document.createElement('canvas');
    canvas.width = v.videoWidth;
    canvas.height = v.videoHeight;
    canvas.getContext('2d')?.drawImage(v, 0, 0);
    canvas.toBlob(
      (blob) => {
        canvas.width = canvas.height = 0;
        if (blob) onPhoto(new File([blob], 'photo.jpg', { type: 'image/jpeg' }));
      },
      'image/jpeg',
      0.92,
    );
  };

  return (
    <div role="dialog" aria-modal="true" aria-label="Take a photo" className="fixed inset-0 z-50 flex flex-col items-center justify-center gap-4 bg-oil p-4">
      <video ref={video} className="frame max-h-[70vh] w-full max-w-md object-contain" muted playsInline aria-label="Camera" />
      {error && <ErrorLine>{error}</ErrorLine>}
      <div className="flex gap-3">
        <Button variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button onClick={shoot} disabled={!live}>
          Capture
        </Button>
      </div>
    </div>
  );
}
