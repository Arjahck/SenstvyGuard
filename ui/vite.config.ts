import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'

// Dev: the admin API runs on :8701 (uv run src/gateway/cli.py serve admin); production: the admin app serves dist/.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8701' } },
  build: { outDir: 'dist', sourcemap: false },
})
