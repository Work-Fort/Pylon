import { defineConfig } from 'vite';
import solid from '@solidjs/vite-plugin';

/** The npm package. Everything from npm stays an import: Solid, Voidable and Lit are the host's. */
export default defineConfig({
  mode: 'production',
  plugins: [solid()],
  publicDir: false,
  logLevel: 'warn',
  build: {
    target: 'es2022',
    outDir: 'dist/lib',
    emptyOutDir: true,
    minify: false,
    lib: { entry: 'src/library/access.ts', formats: ['es'], fileName: () => 'access.js' },
    rolldownOptions: { external: /^[^./\0]/ },
  },
});
