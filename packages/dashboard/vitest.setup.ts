import { configure } from '@testing-library/react';
import { afterEach } from 'vitest';

// Testing Library waits `asyncUtilTimeout` for `findBy*`/`waitFor`, and it defaults to 1000ms. That
// is a *separate* clock from vitest's `testTimeout`: raising the vitest one does nothing for these
// failures, which is why an intermittent "Unable to find an element with the text: key-p2" kept
// surviving bigger and bigger test timeouts. Rendering a whole console page in jsdom takes ~0.9s at
// rest and ~1.9s on a busy box, so a 1s wall is decided by machine load rather than by the code.
// 5s keeps the test honest (a genuinely missing element still fails, just after a longer wait).
configure({ asyncUtilTimeout: 5000 });

// Pages keep their view state in the URL hash (`#/audit?app=billing&result=denied`). The test
// environment keeps one `location` per file, so reset it after each test: a filter left by one test
// must not open the next one filtered. (Node-environment specs have no `window`.)
afterEach(() => {
  if (typeof window !== 'undefined') window.history.replaceState(null, '', '/');
});
