import { defineConfig, devices } from "@playwright/test";

/** The published site against the public testnet. Sends real transactions. */
export default defineConfig({
  testDir: "e2e-live",
  timeout: 1_500_000,
  expect: { timeout: 300_000 },
  workers: 1,
  retries: 0,
  reporter: "list",
  use: { ...devices["Desktop Chrome"], baseURL: process.env.QA_LIVE_URL ?? "https://toastmanau.github.io/ckb-pqr-passkey/" },
});
