// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A fake microphone and MediaRecorder for the voice tests (jsdom has neither).

export class FakeTrack {
  stopped = false;
  stop() {
    this.stopped = true;
  }
}

export function fakeStream(track = new FakeTrack()): MediaStream {
  return { getTracks: () => [track] } as unknown as MediaStream;
}

export class FakeRecorder {
  static supported = ['audio/webm;codecs=opus', 'audio/mp4'];
  static last: FakeRecorder | null = null;
  static isTypeSupported = (m: string) => FakeRecorder.supported.includes(m);
  ondataavailable: ((e: { data: Blob }) => void) | null = null;
  onstop: (() => void) | null = null;
  state: 'inactive' | 'recording' = 'inactive';
  constructor(
    public stream: MediaStream,
    public options: MediaRecorderOptions,
  ) {
    FakeRecorder.last = this;
  }
  get mimeType() {
    return this.options.mimeType ?? '';
  }
  start() {
    this.state = 'recording';
  }
  stop() {
    this.state = 'inactive';
    this.ondataavailable?.({ data: new Blob([new Uint8Array(1200)], { type: this.mimeType }) });
    this.onstop?.();
  }
}
