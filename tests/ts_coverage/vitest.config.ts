import { defineConfig } from 'vitest/config';

const source = '/work/repo/apps/dashboard/src/lib';
const relativeSource = 'repo/apps/dashboard/src/lib';

export default defineConfig({
  root: '/work',
  cacheDir: '/cache/vite',
  oxc: { tsconfig: '/work/tsconfig.json' },
  test: {
    dir: source,
    include: ['**/contract/**/*.spec.ts', '**/fixtures/**/*.spec.ts'],
    exclude: ['**/node_modules/**'],
    environment: 'node',
    coverage: {
      provider: 'v8',
      allowExternal: true,
      include: [`${relativeSource}/contract/**/*.ts`, `${relativeSource}/fixtures/**/*.ts`],
      exclude: ['**/*.[sS][pP][eE][cC].*', '**/*.d.ts', '**/contract/generated/**', '**/fixtures/generate/**'],
      reportsDirectory: '/reports/vitest'
    }
  }
});
