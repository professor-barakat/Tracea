import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// In dev the API runs on :3000; the proxy keeps the browser on one origin, like the nginx image does in production.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/v1': 'http://localhost:3000' } },
  preview: { port: 4173, proxy: { '/v1': 'http://localhost:3000' } },
  test: { environment: 'jsdom', include: ['test/**/*.test.{ts,tsx}'] },
} as Parameters<typeof defineConfig>[0]);
