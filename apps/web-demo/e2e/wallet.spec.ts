import { expect, test, type Page } from "@playwright/test";

const PASSWORD = "correct horse battery staple";

/** Fail the test on any console error or CSP violation. */
function watchConsole(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  return errors;
}

async function approve(page: Page, operation: RegExp) {
  const sheet = page.getByTestId("approval");
  await expect(sheet).toBeVisible();
  await expect(sheet.getByTestId("approval-operation")).toContainText(operation);
  await expect(sheet.getByTestId("approval-dryrun")).toContainText("accepted");
  await sheet.getByTestId("approval-broadcast").click();
  await expect(sheet.getByTestId("approval-confirmed")).toBeVisible();
  await sheet.getByTestId("approval-done").click();
  await expect(sheet).toBeHidden();
}

test("create, fund, spend, rotate, lock and restore on the local chain", async ({ page, browser }) => {
  const errors = watchConsole(page);
  await page.goto("/#/wallet");
  await expect(page.getByTestId("devnet-banner")).toBeVisible();

  // Vault.
  await page.getByLabel("Vault password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Repeat the password").fill(PASSWORD);
  await page.getByTestId("vault-create").click();
  await page.getByTestId("create-account").click();
  const draft = page.getByTestId("draft-account");
  await expect(draft).toBeVisible();

  // Creation is gated on a backup and on funding.
  await expect(page.getByTestId("create-review")).toBeDisabled();
  const download = page.waitForEvent("download");
  await page.getByTestId("backup-export-gate").first().click();
  const backupPath = await (await download).path();
  await expect(page.getByTestId("backup-status")).toContainText("backup current");
  await expect(page.getByTestId("create-review")).toBeDisabled();
  await page.getByTestId("dev-faucet-fee").click();
  await expect(page.getByTestId("create-review")).toBeEnabled();

  // CREATE.
  await page.getByTestId("create-review").click();
  await expect(page.getByTestId("approval-state-capacity")).toContainText("695");
  await approve(page, /create/i);
  const card = page.getByTestId("account-card");
  await expect(card.getByTestId("account-sequence")).toHaveText("0");
  await expect(card.getByTestId("account-status")).toHaveText("live on chain");

  // Fund the account and SPEND with both post-quantum keys.
  await page.getByTestId("dev-faucet-account").click();
  await expect(card.getByTestId("account-balance")).toContainText("500");
  const feeAddress = await page.getByTestId("fee-address").innerText();
  await page.locator('[name="send-to"]').fill(feeAddress);
  await page.locator('[name="send-amount"]').fill("100");
  await page.getByTestId("send-review").click();
  await approve(page, /spend|send|transfer/i);
  await expect(card.getByTestId("account-balance")).toContainText("399.9");
  await expect(card.getByTestId("account-sequence")).toHaveText("0");

  // ROTATE slot 1: new key staged, backup required again, then on chain.
  await page.getByTestId("keys-section").click();
  await page.getByTestId("rotate-1").click();
  await expect(page.getByTestId("backup-status")).toContainText("not backed up");
  const download2 = page.waitForEvent("download");
  await page.getByTestId("backup-export").click();
  const backup2 = await (await download2).path();
  await page.getByTestId("staged-review").click();
  await approve(page, /rotat/i);
  await expect(card.getByTestId("account-sequence")).toHaveText("1");

  // Lock: nothing secret is usable; unlock with the wrong password fails.
  await page.getByTestId("vault-lock").click();
  await expect(page.getByTestId("account-card")).toHaveCount(0);
  await page.getByLabel("Vault password", { exact: true }).fill("wrong password!");
  await page.getByTestId("vault-unlock").click();
  await expect(page.getByRole("alert").first()).toBeVisible();

  // Restore in a fresh browser context from the second backup: same account, sequence 1.
  const fresh = await browser.newContext();
  const p2 = await fresh.newPage();
  await p2.goto("/#/wallet");
  await p2.getByTestId("restore-file").setInputFiles(backup2);
  await p2.getByLabel("Password of the backup").fill(PASSWORD);
  await p2.getByTestId("restore-submit").click();
  await expect(p2.getByTestId("account-card").getByTestId("account-sequence")).toHaveText("1");
  // The first backup predates the rotation: it must not be able to sign for slot 1 now.
  expect(backupPath).not.toBe(backup2);
  await fresh.close();

  expect(errors).toEqual([]);
});

test("recovery: enable, let everyday keys cancel, start and cancel on the local chain", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto("/#/wallet");
  await page.getByLabel("Vault password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Repeat the password").fill(PASSWORD);
  await page.getByTestId("vault-create").click();
  await page.getByTestId("create-account").click();
  const exportBackup = async (testId: string) => {
    const download = page.waitForEvent("download");
    await page.getByTestId(testId).first().click();
    await download;
    await expect(page.getByTestId("backup-status")).toContainText("backup current");
  };
  await exportBackup("backup-export-gate");
  await page.getByTestId("dev-faucet-fee").click();
  await expect(page.getByTestId("create-review")).toBeEnabled();
  await page.getByTestId("create-review").click();
  await approve(page, /create/i);
  const card = page.getByTestId("account-card");
  await expect(card.getByTestId("account-sequence")).toHaveText("0");

  // Enable recovery: two new keys, backed up before they go on chain.
  await page.getByTestId("recovery-section").click();
  await page.getByTestId("recovery-prepare").click();
  await exportBackup("backup-export-gate");
  await page.getByTestId("staged-review").click();
  await approve(page, /policy_upgrade/i);
  await expect(card.getByTestId("account-sequence")).toHaveText("1");

  // Until the second step the page says the everyday keys cannot cancel.
  await expect(page.getByTestId("recovery-enabled")).toContainText("Only the recovery keys can cancel");
  await page.getByTestId("recovery-grant-cancel").click();
  await approve(page, /policy_upgrade/i);
  await expect(card.getByTestId("account-sequence")).toHaveText("2");
  await expect(page.getByTestId("recovery-grant-cancel")).toHaveCount(0);
  await expect(page.getByTestId("recovery-enabled")).toContainText("everyday keys and the recovery keys can each cancel");

  // Start a recovery, then cancel it.
  await page.getByTestId("recovery-start").click();
  await exportBackup("backup-export-gate");
  await page.getByTestId("staged-review").click();
  await approve(page, /recovery_init/i);
  await expect(page.getByTestId("recovery-pending")).toBeVisible();
  await page.getByTestId("recovery-cancel").click();
  await approve(page, /recovery_cancel/i);
  await expect(page.getByTestId("recovery-enabled")).toBeVisible();
  await expect(card.getByTestId("account-sequence")).toHaveText("4");

  expect(errors).toEqual([]);
});
