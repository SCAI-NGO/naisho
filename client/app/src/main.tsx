// SPDX-License-Identifier: AGPL-3.0-or-later

import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/400-italic.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import '@fontsource-variable/syne/index.css';
import 'katex/dist/katex.min.css';
import './styles/index.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { AppProvider } from './core/app';
import { isPwa } from './pwa/client';
import { PwaRuntime } from './pwa/PwaRuntime';

// Screenshots and demos only: the mock build can open a given screen (?screen=/chat/x). Ignored otherwise.
const initialPath = import.meta.env.VITE_NAISHO_MOCK === '1' ? (new URLSearchParams(location.search).get('screen') ?? '/') : '/';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <AppProvider>
      <App initialPath={initialPath} />
      {isPwa && <PwaRuntime />}
    </AppProvider>
  </StrictMode>,
);
