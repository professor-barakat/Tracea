import { defineConfig } from 'vitest/config';

// The outbox is shared by every tenant, and the resilience tests claim rows directly and leave leases behind on
// purpose. Run the test files one after another so one file never claims another file's rows.
export default defineConfig({
  test: { fileParallelism: false },
});
