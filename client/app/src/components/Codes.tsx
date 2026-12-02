// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Every invite-like code (admin invite, trust, device link) is offered both ways (decision 11): as a QR code
// rendered locally, and as text to copy and paste. Receiving works the same way: scan, or paste.

import QRCode from 'qrcode';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { ShareCode } from '@naisho/crypto/facade';
import { copyText, isNative, scanQrNative } from '../platform/native';
import { Button, ErrorLine, TextArea } from './ui';

export function QrCode({ text, className = '' }: { text: string; className?: string }) {
  const path = useMemo(() => {
    const qr = QRCode.create(text, { errorCorrectionLevel: 'M' });
    const n = qr.modules.size;
    let d = '';
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.modules.get(r, c)) d += `M${c + 4} ${r + 4}h1v1h-1z`;
    return { d, size: n + 8 };
  }, [text]);
  return (
    <svg viewBox={`0 0 ${path.size} ${path.size}`} className={className} role="img" aria-label="QR code" shapeRendering="crispEdges">
      <rect width={path.size} height={path.size} fill="#e8e0cf" />
      <path d={path.d} fill="#0b0b0a" />
    </svg>
  );
}

function useCountdown(expiresAt?: number) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!expiresAt) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [expiresAt]);
  if (!expiresAt) return null;
  const left = Math.max(0, Math.round((expiresAt - now) / 1000));
  return left;
}

/** Shows a code as QR plus copyable text. */
export function CodeShare({ code, label }: { code: ShareCode; label: string }) {
  const [copied, setCopied] = useState<boolean | null>(null);
  const left = useCountdown(code.expiresAt);
  return (
    <div className="flex flex-col items-center gap-4">
      <div className="frame bg-bone p-3">
        <QrCode text={code.text} className="h-60 w-60 max-w-[70vw]" />
      </div>
      <p className="text-center text-sm text-bone-dim">{label}</p>
      <div className="w-full">
        <p className="mb-1.5 text-xs uppercase tracking-[0.16em] text-bone-faint">Or copy the code</p>
        <code data-testid="share-code" className="block w-full select-all break-all rounded-md border border-sinew bg-oil-3 p-3 font-mono text-sm leading-relaxed text-bone">
          {code.text}
        </code>
        <div className="mt-2 flex items-center justify-between gap-3">
          <Button variant="ghost" onClick={async () => setCopied(await copyText(code.text))}>
            {copied ? 'Copied' : 'Copy code'}
          </Button>
          {left !== null && (
            <span className="font-mono text-xs text-bone-faint">
              {left > 0 ? `valid for ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : 'expired'}
            </span>
          )}
        </div>
        {copied === false && <ErrorLine>Copying is not available here. Select the code and copy it by hand.</ErrorLine>}
        <p className="mt-2 text-xs leading-relaxed text-bone-faint">Send the text only through a channel you trust; whoever has it can use it.</p>
      </div>
    </div>
  );
}

function WebScanner({ onResult, onClose }: { onResult: (text: string) => void; onClose: () => void }) {
  const video = useRef<HTMLVideoElement>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let stream: MediaStream | null = null;
    let raf = 0;
    let stopped = false;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    (async () => {
      try {
        const { default: jsQR } = await import('jsqr');
        stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
        if (stopped || !video.current) return;
        video.current.srcObject = stream;
        await video.current.play();
        const tick = () => {
          const v = video.current;
          if (stopped || !v || !ctx) return;
          if (v.videoWidth) {
            canvas.width = v.videoWidth;
            canvas.height = v.videoHeight;
            ctx.drawImage(v, 0, 0);
            const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const found = jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
            if (found?.data) return onResult(found.data);
          }
          raf = requestAnimationFrame(tick);
        };
        tick();
      } catch {
        setError('The camera is not available. Paste the code instead.');
      }
    })();
    return () => {
      stopped = true;
      cancelAnimationFrame(raf);
      stream?.getTracks().forEach((t) => t.stop());
    };
  }, [onResult]);
  return (
    <div className="fixed inset-0 z-50 flex flex-col items-center justify-center gap-4 bg-oil p-4">
      <video ref={video} className="frame aspect-square w-full max-w-sm object-cover" muted playsInline />
      {error && <ErrorLine>{error}</ErrorLine>}
      <Button variant="ghost" onClick={onClose}>
        Cancel
      </Button>
    </div>
  );
}

/** Receives a code: scan with the camera, or paste the text. */
export function CodeInput({
  prefix,
  onCode,
  busy = false,
  submitLabel = 'Continue',
  error,
}: {
  prefix: string;
  onCode: (text: string) => void;
  busy?: boolean;
  submitLabel?: string;
  error?: string | null;
}) {
  const [text, setText] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const abort = useRef<AbortController | null>(null);

  const scan = async () => {
    setScanError(null);
    if (!isNative()) return setScanning(true);
    abort.current = new AbortController();
    setScanning(true);
    try {
      const result = await scanQrNative(abort.current.signal);
      if (result) onCode(result.trim());
    } catch {
      setScanError('The camera is not available. Paste the code instead.');
    } finally {
      setScanning(false);
    }
  };

  const trimmed = text.trim();
  const looksRight = trimmed.toLowerCase().startsWith(prefix);
  return (
    <div className="flex flex-col gap-4">
      <Button variant="ghost" onClick={scan} disabled={busy}>
        <svg viewBox="0 0 24 24" className="h-5 w-5" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.6">
          <path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M7 12h10" />
        </svg>
        Scan QR code
      </Button>
      {scanError && <ErrorLine>{scanError}</ErrorLine>}
      <div className="flex items-center gap-3 text-xs uppercase tracking-[0.16em] text-bone-faint">
        <span className="h-px flex-1 bg-sinew" />
        or paste
        <span className="h-px flex-1 bg-sinew" />
      </div>
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (looksRight) onCode(trimmed);
        }}
      >
        <TextArea label="Code" placeholder={`${prefix}…`} value={text} onChange={(e) => setText(e.target.value)} />
        {trimmed && !looksRight && <ErrorLine>{`This is not a code of the right kind. It starts with “${prefix}”.`}</ErrorLine>}
        {error && <ErrorLine>{error}</ErrorLine>}
        <Button type="submit" disabled={!looksRight || busy}>
          {submitLabel}
        </Button>
      </form>
      {scanning && !isNative() && (
        <WebScanner
          onResult={(r) => {
            setScanning(false);
            onCode(r.trim());
          }}
          onClose={() => setScanning(false)}
        />
      )}
      {scanning && isNative() && (
        <div className="scan-overlay fixed inset-x-0 bottom-0 z-50 flex justify-center p-6 pb-[max(1.5rem,env(safe-area-inset-bottom))]">
          <Button variant="ghost" className="bg-oil/80" onClick={() => abort.current?.abort()}>
            Cancel scanning
          </Button>
        </div>
      )}
    </div>
  );
}

/** Big, legible groups of digits for comparing by eye. */
export function SafetyCode({ code }: { code: string }) {
  const groups = code.trim().split(/\s+/);
  return (
    <div data-testid="safety-code" className="grid grid-cols-3 gap-x-4 gap-y-3 font-mono text-2xl tracking-[0.08em] text-bone tabular-nums">
      {groups.map((g, i) => (
        <span key={i} className="text-center">
          {g}
        </span>
      ))}
    </div>
  );
}
