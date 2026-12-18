import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import { svelte } from '@sveltejs/vite-plugin-svelte';

/** Protocol types generated from the Rust crate (read only; never copied or edited here). */
const protoBindings = fileURLToPath(new URL('../crates/qz-proto/bindings', import.meta.url));
const appRoot = fileURLToPath(new URL('.', import.meta.url));

// The Tauri shell loads `dist/` in production and this dev server (fixed port 1420) in development.
export default defineConfig({
  plugins: [svelte()],
  clearScreen: false,
  resolve: {
    alias: { '@proto': protoBindings },
  },
  server: {
    port: 1420,
    strictPort: true,
    // Same host the shell's devUrl uses (http://localhost:1420).
    host: 'localhost',
    fs: { allow: [appRoot, protoBindings] },
    watch: { ignored: ['**/src-tauri/**'] },
  },
  preview: {
    port: 1420,
    strictPort: true,
    host: 'localhost',
  },
  envPrefix: ['VITE_', 'TAURI_ENV_'],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // WebView2 on Windows is evergreen Chromium.
    target: 'chrome120',
    sourcemap: false,
  },
  test: {
    include: ['tests/**/*.test.ts'],
    environment: 'node',
  },
});
