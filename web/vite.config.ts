import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// In development the page runs on Vite's port and /scan and /health go to `vuln-triage serve`.
export default defineConfig({
  plugins: [react()],
  build: {
    // Inlined assets become data: URLs, which the page's CSP blocks.
    assetsInlineLimit: 0,
  },
  server: {
    proxy: {
      '/scan': process.env.API_URL ?? 'http://127.0.0.1:8000',
      '/health': process.env.API_URL ?? 'http://127.0.0.1:8000',
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    restoreMocks: true,
  },
});
