import { defineConfig } from 'vite';

export default defineConfig({
  optimizeDeps: { exclude: ['@blockvault-ai/pqsb'] },
  worker: { format: 'es' },
});
