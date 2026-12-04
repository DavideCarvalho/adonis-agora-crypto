import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [swc.vite({ module: { type: 'es6' } })],
  test: {
    environment: 'node',
    globals: false,
    include: ['test/**/*.{spec,test}.ts'],
    pool: 'forks',
    // The default 5s is not a statement about this suite, it is a guess: a few tests here do real
    // post-quantum work (SLH-DSA `-s` signing is ~1-5s on a loaded box by design), and a release
    // has already gone red because an integration test exceeded it on a saturated runner while
    // taking 829ms locally. Timeouts must not be the thing that decides whether a crypto suite
    // passes. 30s is ~6x the worst honest measurement (4.8s at load average 80 on 8 cores) and
    // still fails fast enough to catch a genuine hang.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
