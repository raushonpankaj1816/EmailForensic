// Shared Vitest setup: jest-dom matchers + explicit RTL cleanup
// (cleanup is explicit because vitest globals are disabled).
import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';

afterEach(() => {
  cleanup();
});
