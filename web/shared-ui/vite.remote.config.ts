import { defineConfig } from 'vite';
import solid from '@solidjs/vite-plugin';
import { notices } from './scripts/notices.mjs';

/** The entry script that Pylon serves. scripts/build-remote.mjs runs this, checks the result and writes the manifest. */
export default defineConfig({
  mode: 'production',
  plugins: [solid(), notices()],
  define: { 'process.env.NODE_ENV': '"production"' },
  publicDir: false,
  logLevel: 'warn',
  build: {
    target: 'es2022',
    outDir: 'dist/remote/build',
    emptyOutDir: true,
    modulePreload: false,
    lib: { entry: 'src/remote.ts', formats: ['es'], fileName: () => 'remoteEntry.js' },
  },
});
