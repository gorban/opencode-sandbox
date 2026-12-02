import { defineConfig } from 'vitest/config';

// The repository is mounted at /work/repo; root is /work so that vite and vitest
// caches land outside the source tree (under /work/node_modules, a cache mount).
const lib = new URL('../../../../../../apps/dashboard/src/lib/', import.meta.url).pathname;
const rel = lib.replace(/^\/work\//, '');

export default defineConfig({
  root: '/work',
  // HOME (/h) is the run's private tmpfs inside the container.
  cacheDir: '/h/vite-cache',
  test: {
    dir: lib,
    include: ['**/contract/**/*.spec.ts', '**/fixtures/**/*.spec.ts'],
    exclude: ['**/node_modules/**'],
    environment: 'node',
    coverage: {
      provider: 'v8',
      allowExternal: true,
      include: [`${rel}contract/**/*.ts`, `${rel}fixtures/**/*.ts`],
      exclude: ['**/*.spec.ts', '**/contract/generated/**'],
      thresholds: { lines: 100, branches: 100, functions: 100, statements: 100 },
      reportsDirectory: '/h/coverage'
    }
  }
});
