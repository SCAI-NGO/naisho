// SPDX-License-Identifier: AGPL-3.0-or-later
import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'org.scaingo.naisho',
  appName: 'Naisho',
  webDir: 'dist',
  // The app's code is bundled; nothing is ever loaded from the instance (brief §5.1). No `server.url`.
  server: {
    androidScheme: 'https',
    cleartext: false,
  },
  android: {
    allowMixedContent: false,
    // The keyboard talks to the WebView's own input connection, which PrivateWebView marks
    // IME_FLAG_NO_PERSONALIZED_LEARNING (Capacitor's captured input would bypass that flag).
    captureInput: false,
    webContentsDebuggingEnabled: false,
  },
  plugins: {
    // Neither plugin may talk to anything beyond the device.
    CapacitorHttp: { enabled: false },
    CapacitorCookies: { enabled: false },
  },
};

export default config;
