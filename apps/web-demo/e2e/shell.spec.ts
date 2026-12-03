import { expect, test } from "@playwright/test";

const ROUTES = ["", "wallet", "account", "inspect", "migration", "lab", "benchmarks", "inventory"];

test("every route renders without console errors or horizontal overflow", async ({ page }) => {
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  for (const r of ROUTES) {
    await page.goto(`/#/${r}`);
    await expect(page.locator("main h1").first()).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, `horizontal overflow on /${r}`).toBeLessThanOrEqual(0);
  }
  expect(errors).toEqual([]);
});

test("production build is read-only while nothing is deployed", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto("http://localhost:4174/#/");
  await expect(page.getByTestId("devnet-banner")).toHaveCount(0);
  await expect(page.getByTestId("manifest-status")).toContainText(/UNDEPLOYED/i);
  await page.goto("http://localhost:4174/#/wallet");
  await expect(page.getByText("deployment unavailable").first()).toBeVisible();
  // A vault can still be made, but nothing that needs the chain is offered.
  await page.getByLabel("Vault password", { exact: true }).fill("correct horse battery staple");
  await page.getByLabel("Repeat the password").fill("correct horse battery staple");
  await page.getByTestId("vault-create").click();
  await expect(page.getByTestId("wallet-unavailable")).toBeVisible();
  await expect(page.getByTestId("create-account")).toBeDisabled();
  await expect(page.getByTestId("fee-balance-unavailable")).toBeVisible();
  expect(errors).toEqual([]);
});
