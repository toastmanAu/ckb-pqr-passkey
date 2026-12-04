import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["testnet/**/*.testnet.ts"],
    testTimeout: 1_800_000,
    hookTimeout: 600_000,
    fileParallelism: false,
    sequence: { concurrent: false },
    bail: 1,
  },
});
