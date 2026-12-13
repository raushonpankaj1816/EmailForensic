import { defineConfig, mergeConfig } from 'vitest/config';
import viteConfig from './vite.config.js';

// Vitest reuses the project's existing Vite config (react plugin + JSX transform)
// and layers the jsdom environment required by @testing-library/*.
// Added as part of Phase 5 frontend unit testing — no application config removed.
export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.js'],
      include: ['src/**/*.test.{js,jsx}'],
      restoreMocks: true,
      unstubGlobals: true,
    },
  }),
);
