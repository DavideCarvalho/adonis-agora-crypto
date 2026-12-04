import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'jsdom',
    globals: true,
    include: ['src/**/*.{spec,test}.{ts,tsx}'],
    pool: 'forks',
    setupFiles: ['./vitest.setup.ts'],
    // These are jsdom + Testing Library tests: the cost is rendering a whole console page, not
    // anything this repo controls, and it is the first thing to inflate when the box is busy.
    // Measured 0.9s worst-case locally, 1.9s at load average 81 on 8 cores, and 5s for a file
    // that had already exceeded the 5s default on CI. 30s leaves the same order of margin as the
    // Node packages and still fails a genuine hang.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
