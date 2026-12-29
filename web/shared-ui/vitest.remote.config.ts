import { defineConfig } from 'vitest/config';

/** The built entry of dist/remote, as it is: no plugin or alias touches it. Run build:remote first. */
export default defineConfig({
  test: {
    environment: 'jsdom', include: ['test/builds/remote.test.ts'], setupFiles: ['test/setup.ts'], testTimeout: 20_000,
    server: { deps: { external: [/dist\/remote\//, /node_modules/] } },
  },
});
