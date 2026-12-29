import { defineConfig } from 'vitest/config';
import solid from '@solidjs/vite-plugin';
import { voidableNotInlined } from './vitest.shared.ts';

/** Unit tests of the source. The two builds have their own runs: test:remote and test:packed. */
export default defineConfig({
  plugins: [solid(), voidableNotInlined()],
  test: {
    environment: 'jsdom',
    include: ['test/**/*.test.{ts,tsx}'],
    exclude: ['test/builds/**'],
    setupFiles: ['test/setup.ts'],
    maxWorkers: 3,
  },
  resolve: { conditions: ['development', 'browser'] },
});
