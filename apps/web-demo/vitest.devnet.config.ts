import { defineConfig } from "vitest/config";

/** SDK additions against a running local dev chain: QA_DEVNET_DIR=<qa-devnet out dir>. */
export default defineConfig({
  test: {
    include: ["tests/devnet/**/*.test.ts"],
    testTimeout: 600_000,
    hookTimeout: 600_000,
    fileParallelism: false,
  },
});
