import { defineConfig, devices } from "@playwright/test";

/**
 * Two servers: the devnet build (full flows against a local chain started by
 * scripts/web-e2e.sh) and the production build, which talks to the public testnet
 * deployment in deploy/testnet.json.
 */
export default defineConfig({
  testDir: "e2e",
  timeout: 240_000,
  expect: { timeout: 60_000 },
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: { trace: "retain-on-failure" },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], baseURL: "http://localhost:4173" } },
    { name: "mobile", testMatch: /shell\.spec\.ts/, use: { ...devices["Pixel 7"], baseURL: "http://localhost:4173" } },
  ],
  webServer: [
    { command: "pnpm exec vite preview --outDir dist-devnet --port 4173 --strictPort --bypass-lock", url: "http://localhost:4173", reuseExistingServer: true },
    { command: "pnpm exec vite preview --outDir dist --port 4174 --strictPort --bypass-lock", url: "http://localhost:4174", reuseExistingServer: true },
  ],
});
