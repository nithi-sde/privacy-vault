/// <reference types="vitest/config" />
import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Same paths as the Vercel proxy (vercel.json): in dev the browser also talks to one origin only
// (localhost:5173), so the SameSite=Strict refresh cookie and the readable CSRF cookie behave as in production.
const api = process.env.PV_DEV_API ?? 'http://localhost:8080'
const proxied = { target: api, changeOrigin: false, xfwd: true }

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { '@': path.resolve(import.meta.dirname, './src') },
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': proxied,
      '/oauth2': proxied,
      '/login/oauth2': proxied,
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    restoreMocks: true,
  },
})
