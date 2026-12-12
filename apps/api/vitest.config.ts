import { defineConfig } from 'vitest/config';

// Both test files drain the outbox, which every tenant shares, so one file could claim the other file's rows. Run
// the files one after another, as the worker tests do.
export default defineConfig({
  test: { fileParallelism: false },
});
