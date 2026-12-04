import { expect, test, type Page } from "@playwright/test";

const PASSWORD = "correct horse battery staple";

function watchConsole(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  return errors;
}

/** A platform authenticator with user verification and the PRF extension, always approving. */
async function virtualPasskeyDevice(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
  return cdp;
}

async function download(page: Page, click: () => Promise<void>): Promise<string> {
  const event = page.waitForEvent("download");
  await click();
  return (await event).path();
}

test("a locked password vault can be reset without the password", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto("/#/wallet");
  // No platform authenticator here: only the password form is offered.
  await expect(page.getByTestId("vault-create-passkey")).toHaveCount(0);
  await page.getByLabel("Vault password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Repeat the password").fill(PASSWORD);
  await page.getByTestId("vault-create").click();
  await expect(page.getByTestId("vault-method")).toHaveText("password");
  await page.getByTestId("vault-lock").click();

  await page.getByTestId("vault-reset-section").click();
  await expect(page.getByTestId("vault-reset")).toBeDisabled();
  await page.getByTestId("vault-reset-confirm").check();
  await page.getByTestId("vault-reset").click();
  await expect(page.getByTestId("vault-create")).toBeVisible();
  // Gone from storage too, not just from the screen.
  await page.reload();
  await expect(page.getByTestId("vault-create")).toBeVisible();
  await expect(page.getByTestId("vault-unlock")).toHaveCount(0);
  expect(errors).toEqual([]);
});

test("passkey vault: create, lock, unlock, back up, reset and restore", async ({ page }) => {
  const errors = watchConsole(page);
  await virtualPasskeyDevice(page);
  await page.goto("/#/wallet");

  await page.getByTestId("vault-create-passkey").click();
  await expect(page.getByTestId("vault-method")).toHaveText("passkey");
  await page.getByTestId("create-account").click();
  await expect(page.getByTestId("draft-account")).toBeVisible();

  // The stored vault names the passkey and holds no password parameters.
  const passkeyBackup = await download(page, () => page.getByTestId("backup-export-gate").first().click());
  const fs = await import("node:fs");
  const blob = JSON.parse(fs.readFileSync(passkeyBackup, "utf8"));
  expect(blob.kdf.name).toBe("webauthn-prf");
  expect(blob.kdf.rpId).toBe("localhost");

  await page.getByTestId("password-copy-section").click();
  await page.locator('[name="copy-password"]').fill(PASSWORD);
  await page.locator('[name="copy-confirm"]').fill(PASSWORD);
  const passwordCopy = await download(page, () => page.getByTestId("password-copy-export").click());
  expect(JSON.parse(fs.readFileSync(passwordCopy, "utf8")).kdf.name).toBe("argon2id");

  // Lock and unlock with the passkey: no password field anywhere.
  await page.getByTestId("vault-lock").click();
  await expect(page.getByLabel("Vault password", { exact: true })).toHaveCount(0);
  await page.getByTestId("vault-unlock-passkey").click();
  await expect(page.getByTestId("draft-account")).toBeVisible();

  await page.getByTestId("vault-lock").click();

  // Reset, then restore the passkey backup with the passkey.
  await page.getByTestId("vault-reset-section").click();
  await page.getByTestId("vault-reset-confirm").check();
  await page.getByTestId("vault-reset").click();
  await expect(page.getByTestId("vault-create-passkey")).toBeVisible();
  await page.getByTestId("restore-file").setInputFiles(passkeyBackup);
  await expect(page.getByLabel("Password of the backup")).toHaveCount(0);
  await page.getByTestId("restore-submit").click();
  await expect(page.getByTestId("vault-method")).toHaveText("passkey");
  await expect(page.getByTestId("draft-account")).toBeVisible();

  // Reset again and restore the password copy: it needs no passkey at all.
  await page.getByTestId("vault-lock").click();
  await page.getByTestId("vault-reset-section").click();
  await page.getByTestId("vault-reset-confirm").check();
  await page.getByTestId("vault-reset").click();
  await expect(page.getByTestId("vault-create-passkey")).toBeVisible();
  await page.getByTestId("restore-file").setInputFiles(passwordCopy);
  await page.getByLabel("Password of the backup").fill(PASSWORD);
  await page.getByTestId("restore-submit").click();
  await expect(page.getByTestId("vault-method")).toHaveText("password");
  await expect(page.getByTestId("draft-account")).toBeVisible();
  expect(errors).toEqual([]);
});

test("a passkey without the PRF extension is refused and no vault is made", async ({ page }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: false,
    },
  });
  await page.goto("/#/wallet");
  await page.getByTestId("vault-create-passkey").click();
  await expect(page.getByRole("alert").first()).toContainText(/PRF|vault secret/i);
  await page.reload();
  await expect(page.getByTestId("vault-create-passkey")).toBeVisible();
  await expect(page.getByTestId("vault-unlock-passkey")).toHaveCount(0);
});
