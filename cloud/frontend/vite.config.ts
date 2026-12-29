import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  server: {
    fs: { allow: ['.', '../../frontend_shared'] },
    port: 3001,
    proxy: {
      '/api': 'http://localhost:8001',
    },
  },
});
