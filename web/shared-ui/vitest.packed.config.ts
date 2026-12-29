import { defineConfig } from 'vitest/config';

/** For the host project that scripts/test-packed.mjs makes. */
export default defineConfig({
  test: {
    environment: 'jsdom', include: ['test/builds/packed.test.ts'], setupFiles: ['test/setup.ts'], testTimeout: 20_000,
    // Vite resolves these for browsers; Node alone would take Solid's server build.
    server: { deps: { inline: [/@workfort\/shared-ui/, /solid-js/, /@solidjs\//] } },
  },
  resolve: { conditions: ['browser'] },
});
