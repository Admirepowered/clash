import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  base: '/ui/',
  plugins: [react()],
  build: {
    outDir: '../dist',
    emptyOutDir: true,
    sourcemap: false,
    minify: 'esbuild',
  },
  server: {
    port: 5173,
    proxy: {
      '/proxies': 'http://127.0.0.1:9091',
      '/configs': 'http://127.0.0.1:9091',
      '/rules': 'http://127.0.0.1:9091',
      '/version': 'http://127.0.0.1:9091',
      '/providers': 'http://127.0.0.1:9091',
      '/connections': { target: 'ws://127.0.0.1:9091', ws: true },
      '/traffic': { target: 'ws://127.0.0.1:9091', ws: true },
      '/logs': { target: 'ws://127.0.0.1:9091', ws: true },
    },
  },
})
