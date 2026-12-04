/**
 * Recovery through the published site on the public testnet: enable recovery, let the
 * everyday keys cancel, start a recovery and cancel it, then start another and finalize it.
 *
 *   QA_TESTNET_KEY=<funded secp256k1 key> QA_LIVE_OUT=<directory outside the repo> \
 *     pnpm exec playwright test --config playwright.live.config.ts recovery
 *
 * The key only pays CKB into the fee wallet the page shows; the page builds and signs
 * everything else. Evidence is written to deploy/testnet-browser-recovery-proof.json after
 * every step, so a late failure keeps the earlier steps. Who signed each transaction is
 * read back from the node with the SDK, not taken from the page.
 */
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join, resolve } from "node:path";
import { ccc } from "@ckb-ccc/core";
import { expect, test } from "@playwright/test";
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
const PROOF = join(ROOT, "deploy/testnet-browser-recovery-proof.json");

type Step = { step: string; tx_hash: string; confirmation: string; operation?: number; signed_by_slots?: number[] };

test("recovery, cancel by the everyday keys and finalize through the published site on testnet", async ({ page, baseURL }) => {
  const out = env("QA_LIVE_OUT");
  mkdirSync(out, { recursive: true, mode: 0o700 });
  const password = randomBytes(18).toString("base64url");
  writeFileSync(join(out, "vault-password.txt"), password + "\n", { mode: 0o600 });
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));

  const client = new ccc.ClientPublicTestnet();
  const core = await loadCoreNode();
  const manifest = parseManifest(JSON.parse(readFileSync(join(ROOT, "deploy/testnet.json"), "utf8")));
  await verifyManifest(client, manifest);

  const proof: Record<string, unknown> & { steps: Step[] } = {
    site: baseURL, browser: "Chromium (Playwright, headless)", started: new Date().toISOString(), steps: [],
  };
  const save = () => writeFileSync(PROOF, JSON.stringify({ ...proof, console_errors: errors }, null, 2) + "\n");

  /** Approve the open sheet, then read the committed transaction's proofs back from the node. */
  async function approve(step: string, operation: RegExp): Promise<Step> {
    const sheet = page.getByTestId("approval");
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
      expect(action.proofs.every((p) => p.valid)).toBe(true);
      entry.operation = action.operation;
      entry.signed_by_slots = action.proofs.map((p) => p.slot).sort((a, b) => a - b);
    }
    proof.steps.push(entry);
    save();
    await sheet.getByTestId("approval-done").click();
    await expect(sheet).toBeHidden();
    return entry;
  }
  const exportBackup = async (testId: string, file: string) => {
    const download = page.waitForEvent("download");
    await page.getByTestId(testId).first().click();
    copyFileSync(await (await download).path(), join(out, file));
    await expect(page.getByTestId("backup-status")).toContainText("backup current");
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
    outputs: [{ lock: (await ccc.Address.fromString(feeAddress, client)).script, capacity: 2000n * CKB }],
  });
  await fund.completeInputsByCapacity(funder);
  await fund.completeFeeBy(funder, 1200n);
  proof.steps.push({ step: "fund the fee wallet (outside the page)", tx_hash: await funder.sendTransaction(fund), confirmation: "" });
  save();
  await expect(page.getByTestId("create-review")).toBeEnabled();

  await page.getByTestId("create-review").click();
  await approve("create", /create/i);
  const card = page.getByTestId("account-card");
  await expect(card.getByTestId("account-sequence")).toHaveText("0");
  proof.account_address = (await page.getByTestId("account-address").innerText()).trim();
  proof.public_view = await page.getByTestId("public-link").getAttribute("href");

  // Enable recovery: two new keys, backed up before they go on chain.
  await page.getByTestId("recovery-section").click();
  await page.getByTestId("recovery-prepare").click();
  await exportBackup("backup-export-gate", "vault-backup-2-recovery-keys.json");
  await page.getByTestId("staged-review").click();
  await approve("policy upgrade: enable recovery", /policy_upgrade/i);
  await expect(card.getByTestId("account-sequence")).toHaveText("1");

  // Second policy upgrade: the everyday keys gain the cancel permission.
  await expect(page.getByTestId("recovery-enabled")).toContainText("Only the recovery keys can cancel");
  await page.getByTestId("recovery-grant-cancel").click();
  await approve("policy upgrade: everyday keys may cancel", /policy_upgrade/i);
  await expect(card.getByTestId("account-sequence")).toHaveText("2");
  await expect(page.getByTestId("recovery-enabled")).toContainText("everyday keys and the recovery keys can each cancel");

  // Start a recovery and cancel it. The page picks the keys; the node says which signed.
  await page.getByTestId("recovery-start").click();
  await exportBackup("backup-export-gate", "vault-backup-3-first-proposal.json");
  await page.getByTestId("staged-review").click();
  const init1 = await approve("recovery start", /recovery_init/i);
  expect(init1.signed_by_slots).toEqual([3, 4]);
  await expect(page.getByTestId("recovery-pending")).toBeVisible();
  await page.getByTestId("recovery-cancel").click();
  const cancel = await approve("recovery cancel", /recovery_cancel/i);
  expect(cancel.signed_by_slots).toEqual([1, 2]);
  await expect(page.getByTestId("recovery-enabled")).toBeVisible();
  await expect(card.getByTestId("account-sequence")).toHaveText("4");

  // Start again and let it mature. The finalize button stays disabled until the delay passes.
  await page.getByTestId("recovery-start").click();
  await exportBackup("backup-export-gate", "vault-backup-4-second-proposal.json");
  await page.getByTestId("staged-review").click();
  await approve("recovery start (second)", /recovery_init/i);
  await expect(page.getByTestId("recovery-pending")).toBeVisible();
  await expect(page.getByTestId("recovery-finalize")).toBeDisabled();
  proof.finalize_disabled_while_immature = true;
  await expect(page.getByTestId("recovery-finalize")).toBeEnabled();
  await page.getByTestId("recovery-finalize").click();
  await approve("recovery finalize", /recovery_finalize/i);
  await expect(card.getByTestId("account-sequence")).toHaveText("6");
  await expect(card.getByTestId("account-status")).toHaveText("live on chain");

  const last = page.waitForEvent("download");
  await page.getByTestId("backup-export").click();
  copyFileSync(await (await last).path(), join(out, "vault-backup-5-final.json"));
  proof.final_state_sequence = "6";
  proof.finished = new Date().toISOString();
  save();
  expect(errors).toEqual([]);
});
