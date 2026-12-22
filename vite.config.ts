import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { platformProxyPlugin } from './server/platform-proxy.mjs';

export default defineConfig({
  plugins: [react(), platformProxyPlugin()],
  server: { host: '127.0.0.1', port: 5173 },
  preview: { host: '127.0.0.1', port: 4173 },
  build: { outDir: 'dist', chunkSizeWarningLimit: 1600 },
});
