/**
 * Create and spend through the published site on the public testnet.
 *
 *   QA_TESTNET_KEY=<funded secp256k1 key> QA_LIVE_OUT=<directory outside the repo> \
 *     pnpm exec playwright test --config playwright.live.config.ts
 *
 * The key only pays CKB into the fee wallet the page shows; the page itself builds and
 * signs everything else. The encrypted vault backup and its password go to QA_LIVE_OUT.
 * Public evidence is written to deploy/testnet-browser-proof.json.
 */
import { copyFileSync, mkdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join, resolve } from "node:path";
import { ccc } from "@ckb-ccc/core";
import { expect, test, type Page } from "@playwright/test";

const env = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} not set`);
  return v;
};
const CKB = 100_000_000n;
const HASH = /0x[0-9a-f]{64}/;

type Step = { step: string; tx_hash: string; confirmation: string };

async function approve(page: Page, step: string, operation: RegExp, steps: Step[]) {
  const sheet = page.getByTestId("approval");
  await expect(sheet).toBeVisible();
  await expect(sheet.getByTestId("approval-operation")).toContainText(operation);
  await expect(sheet.getByTestId("approval-dryrun")).toContainText("accepted");
  await sheet.getByTestId("approval-broadcast").click();
  const done = sheet.getByTestId("approval-confirmed");
  await expect(done).toBeVisible();
  const href = await done.locator('a[href*="inspect"]').getAttribute("href");
  const hash = HASH.exec(href ?? "")?.[0];
  if (!hash) throw new Error(`${step}: no transaction hash on the confirmation`);
  steps.push({ step, tx_hash: hash, confirmation: (await done.locator("span").first().innerText()).trim() });
  await sheet.getByTestId("approval-done").click();
  await expect(sheet).toBeHidden();
}

test("create, deposit and spend through the published site on testnet", async ({ page, baseURL }) => {
  const out = env("QA_LIVE_OUT");
  mkdirSync(out, { recursive: true, mode: 0o700 });
  const password = randomBytes(18).toString("base64url");
  writeFileSync(join(out, "vault-password.txt"), password + "\n", { mode: 0o600 });
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  const steps: Step[] = [];
  const started = new Date().toISOString();

  await page.goto("#/wallet");
  await expect(page.getByTestId("devnet-banner")).toHaveCount(0);
  await page.getByLabel("Vault password", { exact: true }).fill(password);
  await page.getByLabel("Repeat the password").fill(password);
  await page.getByTestId("vault-create").click();
  await page.getByTestId("create-account").click();
  await expect(page.getByTestId("draft-account")).toBeVisible();

  const download = page.waitForEvent("download");
  await page.getByTestId("backup-export-gate").first().click();
  copyFileSync(await (await download).path(), join(out, "vault-backup-before-create.json"));
  await expect(page.getByTestId("backup-status")).toContainText("backup current");
  await expect(page.getByTestId("create-review")).toBeDisabled();

  // Pay into the page's fee wallet from outside, as a user would from a faucet.
  const feeAddress = (await page.getByTestId("fee-address").innerText()).trim();
  const client = new ccc.ClientPublicTestnet();
  const funder = new ccc.SignerCkbPrivateKey(client, env("QA_TESTNET_KEY"));
  const fund = ccc.Transaction.from({
    outputs: [{ lock: (await ccc.Address.fromString(feeAddress, client)).script, capacity: 1100n * CKB }],
  });
  await fund.completeInputsByCapacity(funder);
  await fund.completeFeeBy(funder, 1200n);
  const fundHash = await funder.sendTransaction(fund);
  steps.push({ step: "fund the fee wallet (outside the page)", tx_hash: fundHash, confirmation: "" });
  await expect(page.getByTestId("create-review")).toBeEnabled();

  await page.getByTestId("create-review").click();
  await expect(page.getByTestId("approval-state-capacity")).toContainText("695");
  await approve(page, "create", /create/i, steps);
  const card = page.getByTestId("account-card");
  await expect(card.getByTestId("account-sequence")).toHaveText("0");
  await expect(card.getByTestId("account-status")).toHaveText("live on chain");
  const accountAddress = (await page.getByTestId("account-address").innerText()).trim();
  const publicLink = await page.getByTestId("public-link").getAttribute("href");

  await page.locator('[name="deposit-amount"]').fill("300");
  await page.getByTestId("deposit-review").click();
  await approve(page, "deposit from the fee wallet", /deposit|fund|send|transfer/i, steps);
  await expect(card.getByTestId("account-balance")).toContainText("300");

  await page.locator('[name="send-to"]').fill(feeAddress);
  await page.locator('[name="send-amount"]').fill("100");
  await page.getByTestId("send-review").click();
  await approve(page, "spend with both post-quantum keys", /spend|send|transfer/i, steps);
  await expect(card.getByTestId("account-balance")).toContainText("199.9");
  await expect(card.getByTestId("account-sequence")).toHaveText("0");

  const download2 = page.waitForEvent("download");
  await page.getByTestId("backup-export").click();
  copyFileSync(await (await download2).path(), join(out, "vault-backup.json"));

  const buildId = (await page.getByTestId("build-id").innerText()).trim();
  writeFileSync(
    resolve(import.meta.dirname, "../../../deploy/testnet-browser-proof.json"),
    JSON.stringify({
      site: baseURL, build_id: buildId, browser: "Chromium (Playwright, headless)", started, finished: new Date().toISOString(),
      account_address: accountAddress, public_view: publicLink, fee_wallet_address: feeAddress, steps, console_errors: errors,
    }, null, 2) + "\n",
  );
  expect(errors).toEqual([]);
});
