/**
 * Rotation and restore through the published site on the public testnet: create, rotate
 * the key in slot 1, restore the backup in a fresh browser profile, then deposit and spend
 * from the restored vault with the rotated key.
 *
 *   QA_TESTNET_KEY=<funded secp256k1 key> QA_LIVE_OUT=<directory outside the repo> \
 *     pnpm exec playwright test --config playwright.live.config.ts rotate
 *
 * The key only pays CKB into the fee wallet the page shows; the page builds and signs
 * everything else. Evidence is written to deploy/testnet-browser-rotate-proof.json after
 * every step, so a late failure keeps the earlier steps. Who signed each transaction is
 * read back from the node with the SDK, not taken from the page.
 */
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join, resolve } from "node:path";
import { ccc } from "@ckb-ccc/core";
import { expect, test, type Page } from "@playwright/test";
import { inspectTransaction, parseManifest, verifyManifest } from "@ckb-quantum-account/sdk";
import { loadCoreNode } from "../../../packages/account-sdk/src/node.js";

const env = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} not set`);
  return v;
};
const CKB = 100_000_000n;
const HASH = /0x[0-9a-f]{64}/;
const ROOT = resolve(import.meta.dirname, "../../..");
const PROOF = join(ROOT, "deploy/testnet-browser-rotate-proof.json");

type Step = { step: string; tx_hash: string; confirmation: string; operation?: number; signed_by_slots?: number[] };

test("rotate, restore in a fresh profile and spend through the published site on testnet", async ({ page, browser, baseURL }) => {
  const out = env("QA_LIVE_OUT");
  mkdirSync(out, { recursive: true, mode: 0o700 });
  const password = randomBytes(18).toString("base64url");
  writeFileSync(join(out, "vault-password.txt"), password + "\n", { mode: 0o600 });
  const errors: string[] = [];
  const watch = (p: Page) => {
    p.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    p.on("pageerror", (e) => errors.push(String(e)));
  };
  watch(page);

  const client = new ccc.ClientPublicTestnet();
  const core = await loadCoreNode();
  const manifest = parseManifest(JSON.parse(readFileSync(join(ROOT, "deploy/testnet.json"), "utf8")));
  await verifyManifest(client, manifest);

  const proof: Record<string, unknown> & { steps: Step[] } = {
    site: baseURL, browser: "Chromium (Playwright, headless)", started: new Date().toISOString(), steps: [],
  };
  const save = () => writeFileSync(PROOF, JSON.stringify({ ...proof, console_errors: errors }, null, 2) + "\n");

  /** Approve the open sheet, then read the committed transaction's proofs back from the node. */
  async function approve(p: Page, step: string, operation: RegExp): Promise<Step> {
    const sheet = p.getByTestId("approval");
    await expect(sheet).toBeVisible();
    await expect(sheet.getByTestId("approval-operation")).toContainText(operation);
    await expect(sheet.getByTestId("approval-dryrun")).toContainText("accepted");
    await sheet.getByTestId("approval-broadcast").click();
    const done = sheet.getByTestId("approval-confirmed");
    await expect(done).toBeVisible();
    const hash = HASH.exec((await done.locator('a[href*="inspect"]').getAttribute("href")) ?? "")?.[0];
    if (!hash) throw new Error(`${step}: no transaction hash on the confirmation`);
    const entry: Step = { step, tx_hash: hash, confirmation: (await done.locator("span").first().innerText()).trim() };
    const action = (await inspectTransaction(core, client, manifest, hash)).actions[0];
    if (action) {
      expect(action.proofs.every((x) => x.valid)).toBe(true);
      entry.operation = action.operation;
      entry.signed_by_slots = action.proofs.map((x) => x.slot).sort((a, b) => a - b);
    }
    proof.steps.push(entry);
    save();
    await sheet.getByTestId("approval-done").click();
    await expect(sheet).toBeHidden();
    return entry;
  }
  const exportBackup = async (testId: string, file: string): Promise<string> => {
    const download = page.waitForEvent("download");
    await page.getByTestId(testId).first().click();
    const path = join(out, file);
    copyFileSync(await (await download).path(), path);
    await expect(page.getByTestId("backup-status")).toContainText("backup current");
    return path;
  };

  await page.goto("#/wallet");
  await expect(page.getByTestId("devnet-banner")).toHaveCount(0);
  proof.build_id = (await page.getByTestId("build-id").innerText()).trim();
  await page.getByLabel("Vault password", { exact: true }).fill(password);
  await page.getByLabel("Repeat the password").fill(password);
  await page.getByTestId("vault-create").click();
  await page.getByTestId("create-account").click();
  await expect(page.getByTestId("draft-account")).toBeVisible();
  await exportBackup("backup-export-gate", "vault-backup-1-before-create.json");

  // Pay into the page's fee wallet from outside, as a user would from a faucet.
  const feeAddress = (await page.getByTestId("fee-address").innerText()).trim();
  proof.fee_wallet_address = feeAddress;
  const funder = new ccc.SignerCkbPrivateKey(client, env("QA_TESTNET_KEY"));
  const fund = ccc.Transaction.from({
    outputs: [{ lock: (await ccc.Address.fromString(feeAddress, client)).script, capacity: 1200n * CKB }],
  });
  await fund.completeInputsByCapacity(funder);
  await fund.completeFeeBy(funder, 1200n);
  proof.steps.push({ step: "fund the fee wallet (outside the page)", tx_hash: await funder.sendTransaction(fund), confirmation: "" });
  save();
  await expect(page.getByTestId("create-review")).toBeEnabled();

  await page.getByTestId("create-review").click();
  await approve(page, "create", /create/i);
  const card = page.getByTestId("account-card");
  await expect(card.getByTestId("account-sequence")).toHaveText("0");
  const accountAddress = (await page.getByTestId("account-address").innerText()).trim();
  proof.account_address = accountAddress;
  proof.public_view = await page.getByTestId("public-link").getAttribute("href");

  // ROTATE slot 1: the new key is staged, must be backed up, then goes on chain.
  await page.getByTestId("keys-section").click();
  await page.getByTestId("rotate-1").click();
  await expect(page.getByTestId("backup-status")).toContainText("not backed up");
  const backup = await exportBackup("backup-export", "vault-backup-2-after-rotate-staged.json");
  await page.getByTestId("staged-review").click();
  await approve(page, "rotate the key in slot 1", /rotat/i);
  await expect(card.getByTestId("account-sequence")).toHaveText("1");

  // RESTORE in a fresh browser profile: no storage is shared with the first page.
  const fresh = await browser.newContext();
  const p2 = await fresh.newPage();
  watch(p2);
  await p2.goto(new URL("#/wallet", baseURL).toString());
  await p2.getByTestId("restore-file").setInputFiles(backup);
  await p2.getByLabel("Password of the backup").fill(password);
  await p2.getByTestId("restore-submit").click();
  const card2 = p2.getByTestId("account-card");
  await expect(card2.getByTestId("account-sequence")).toHaveText("1");
  await expect(card2.getByTestId("account-status")).toHaveText("live on chain");
  expect((await p2.getByTestId("account-address").innerText()).trim()).toBe(accountAddress);
  expect((await p2.getByTestId("fee-address").innerText()).trim()).toBe(feeAddress);
  proof.restored_in_fresh_profile = true;

  // The restored vault must be able to sign with the rotated key, not merely display it.
  await p2.locator('[name="deposit-amount"]').fill("300");
  await p2.getByTestId("deposit-review").click();
  await approve(p2, "deposit from the fee wallet (restored vault)", /deposit|fund|send|transfer/i);
  await expect(card2.getByTestId("account-balance")).toContainText("300");
  await p2.locator('[name="send-to"]').fill(feeAddress);
  await p2.locator('[name="send-amount"]').fill("100");
  await p2.getByTestId("send-review").click();
  const spend = await approve(p2, "spend from the restored vault with the rotated key", /spend|send|transfer/i);
  expect(spend.signed_by_slots).toEqual([1, 2]);
  await expect(card2.getByTestId("account-balance")).toContainText("199.9");
  await fresh.close();

  proof.final_state_sequence = "1";
  proof.finished = new Date().toISOString();
  save();
  expect(errors).toEqual([]);
});
