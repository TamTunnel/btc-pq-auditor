// SPDX-License-Identifier: Apache-2.0

import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  base: '/btc-pq-auditor/',
  plugins: [react()],
  build: {
    target: 'es2022',
  },
  server: {
    fs: {
      allow: ['..', '../..'],
    },
  },
});
