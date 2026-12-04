import { useEffect, useRef, useState, type ReactNode } from "react";
import { ccc } from "@ckb-ccc/core";
import { algorithmName, operationName, scriptFromPacked, suiteOf, testnetAddress } from "@ckb-quantum-account/sdk";
import { DeploymentBadge } from "../components/NetworkPanel";
import { StateView } from "../components/StateView";
import {
  ActionStatus, Badge, Callout, CopyButton, Field, Hash, KV, Provenance, Qr, Spinner, downloadText, useAction, useAsync,
} from "../components/ui";
import { errorText, formatCkb, parseCkb } from "../lib/format";
import {
  bumpRefresh, chainTip, deployment, offlineClient, refreshTick, waitCommitted, type Live,
} from "../lib/network";
import { useStore } from "../lib/store";
import { requestApproval, type Proposal } from "../lib/txflow";
import {
  CKB, DEMO_RECOVERY_DELAY, draftAccount, draftStateCapacity, discardDraft, everydayCanCancel, feeAddress, feeLock, holdsAllKeys, loadAccount,
  parseTestnetAddress, proposeCreate, proposeFeeTransfer, proposeGrantCancel, proposeRecoveryCancel, proposeRecoveryFinalize,
  proposeRecoveryInit, proposeRecoverySetup, proposeRotate, proposeSend, settlePendingCreate, stageRecoveryProposal,
  stageRecoverySetup, stageRotate, unstage, type AccountView,
} from "../lib/wallet";
import { href } from "../router";
import {
  AUTO_LOCK_MS, backupCurrent, backupMethod, createVault, createVaultWithPasskey, exportBackup, exportPasswordBackup,
  importBackup, lock, resetVault, unlock, vault,
  type AccountRecord, type UnlockMethod, type VaultData,
} from "../vault/session";
import { passkeyAvailable } from "../vault/passkey";

const SIGNING = "Building and signing (SLH-DSA signatures take a few seconds)";

/** Build a proposal, show the approval screen, then refresh chain-derived views. */
async function approve(live: Live, build: () => Promise<Proposal>): Promise<void> {
  const proposal = await build();
  await requestApproval(live.client, proposal);
  bumpRefresh();
}

// ------------------------------------------------------------------ vault forms

/** null while the check is running. */
function usePasskeyAvailable(): boolean | null {
  const [available, setAvailable] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    void passkeyAvailable().then((a) => { if (live) setAvailable(a); });
    return () => { live = false; };
  }, []);
  return available;
}

function CreateVault() {
  const passkey = usePasskeyAvailable();
  const action = useAction();
  if (passkey === null) return <div className="card"><Spinner label="Checking what this device can use to protect a vault" /></div>;
  if (!passkey) return <CreatePasswordVault />;
  return (
    <>
      <section className="card accent" aria-labelledby="cp-title">
        <h3 id="cp-title">Create a vault with a passkey</h3>
        <p className="muted small prose">
          The vault holds your account keys and the fee wallet key. With a passkey it is unlocked by this device's
          fingerprint, face or screen lock: there is no password to remember. The passkey produces the encryption key
          (WebAuthn PRF, then AES-256-GCM); it does not sign transactions, the post-quantum keys inside the vault do.
        </p>
        <p className="muted small prose">
          The vault opens only where this passkey exists. If the passkey is deleted, or does not sync to a new device,
          only a password-protected backup copy can restore the keys. You can export one after creating the vault.
        </p>
        <div>
          <button
            type="button"
            className="btn primary"
            disabled={!!action.busy}
            data-testid="vault-create-passkey"
            onClick={() => void action.run("Waiting for the passkey", async () => { await createVaultWithPasskey(); })}
          >
            Create vault with a passkey
          </button>
        </div>
        <ActionStatus action={action} />
      </section>
      <details>
        <summary data-testid="vault-password-option">Use a password instead</summary>
        <CreatePasswordVault />
      </details>
    </>
  );
}

function CreatePasswordVault() {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const action = useAction();
  return (
    <section className="card accent" aria-labelledby="cv-title">
      <h3 id="cv-title">Create a vault with a password</h3>
      <p className="muted small prose">
        The vault holds your account keys and the fee wallet key, encrypted with a key derived from your password
        (Argon2id, then AES-256-GCM). It never leaves this device unless you export a backup. The password cannot be
        recovered: without it the keys are gone, and all you can do is reset the vault and start again.
      </p>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (password.length < 10) return setProblem("Use at least 10 characters. A long passphrase is best.");
          if (password !== confirm) return setProblem("The two passwords do not match.");
          setProblem(null);
          void action.run("Deriving the vault key (calibrating to this device)", async () => {
            await createVault(password);
            setPassword("");
            setConfirm("");
          });
        }}
      >
        <Field label="Vault password" type="password" value={password} onChange={setPassword} autoComplete="new-password" name="new-password" help="At least 10 characters." />
        <Field label="Repeat the password" type="password" value={confirm} onChange={setConfirm} autoComplete="new-password" name="confirm-password" error={problem} />
        <div><button type="submit" className="btn primary" disabled={!!action.busy} data-testid="vault-create">Create vault</button></div>
        <ActionStatus action={action} />
      </form>
    </section>
  );
}

function Unlock({ method }: { method: UnlockMethod }) {
  const [password, setPassword] = useState("");
  const action = useAction();
  if (method === "passkey") {
    return (
      <section className="card accent" aria-labelledby="ul-title">
        <h3 id="ul-title">Unlock your vault</h3>
        <p className="muted small">This vault is protected by a passkey on this device.</p>
        <div>
          <button
            type="button"
            className="btn primary"
            disabled={!!action.busy}
            data-testid="vault-unlock-passkey"
            onClick={() => void action.run("Waiting for the passkey", async () => { await unlock(null); })}
          >
            Unlock with the passkey
          </button>
        </div>
        <ActionStatus action={action} />
      </section>
    );
  }
  return (
    <section className="card accent" aria-labelledby="ul-title">
      <h3 id="ul-title">Unlock your vault</h3>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          void action.run("Deriving the vault key", async () => {
            await unlock(password);
            setPassword("");
          });
        }}
      >
        <Field label="Vault password" type="password" value={password} onChange={setPassword} autoComplete="current-password" name="password" />
        <div><button type="submit" className="btn primary" disabled={!!action.busy || !password} data-testid="vault-unlock">Unlock</button></div>
        <ActionStatus action={action} />
      </form>
    </section>
  );
}

/** Delete the stored vault without unlocking it: the way out of a lost password or passkey. */
function Reset({ method }: { method: UnlockMethod }) {
  const [agreed, setAgreed] = useState(false);
  const action = useAction();
  return (
    <section className="card" aria-labelledby="rv-title">
      <h3 id="rv-title">Reset: delete this vault</h3>
      <p className="muted small prose">
        Use this if you cannot unlock the vault. It deletes the encrypted vault from this browser so you can create a
        new one. Nothing on the chain changes: accounts whose keys were only in this vault stay where they are, and
        their funds and the fee wallet's balance can no longer be moved by anyone unless you have a backup file you
        can open.
      </p>
      {method === "passkey" && (
        <p className="muted small prose">
          The passkey itself stays in your device's password manager. It is useless without the vault; delete it there.
        </p>
      )}
      <label className="check">
        <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} data-testid="vault-reset-confirm" />
        <span>I understand that the keys in this vault are deleted for good and cannot be recovered without a backup.</span>
      </label>
      <div>
        <button
          type="button"
          className="btn danger"
          disabled={!agreed || !!action.busy}
          data-testid="vault-reset"
          onClick={() => void action.run("Deleting the vault", async () => { await resetVault(); })}
        >
          Delete the vault and start again
        </button>
      </div>
      <ActionStatus action={action} />
    </section>
  );
}

function Restore({ replacing }: { replacing: boolean }) {
  const [password, setPassword] = useState("");
  const [agreed, setAgreed] = useState(false);
  const [fileName, setFileName] = useState("");
  const [method, setMethod] = useState<UnlockMethod | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const action = useAction();
  return (
    <section className="card" aria-labelledby="rs-title">
      <h3 id="rs-title">Restore from a backup file</h3>
      <p className="muted small prose">
        A backup is the encrypted vault itself. A password backup opens with the password it was made with, in any
        browser, on any device and from any address this application is served from. A passkey backup opens only with
        that passkey, on this site.
      </p>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          void action.run("Decrypting the backup", async () => {
            const f = file.current?.files?.[0];
            if (!f) throw new Error("Choose a backup file first.");
            if (f.size > 4 * 1024 * 1024) throw new Error("That file is too large to be a vault backup.");
            const text = await f.text();
            await importBackup(text, backupMethod(text) === "passkey" ? null : password);
            setPassword("");
          });
        }}
      >
        <div className="field">
          <label htmlFor="backup-file">Backup file</label>
          <input id="backup-file" ref={file} type="file" accept="application/json,.json" data-testid="restore-file"
            onChange={(e) => {
              const f = e.target.files?.[0];
              setFileName(f?.name ?? "");
              setMethod(null);
              if (f && f.size <= 4 * 1024 * 1024) void f.text().then((t) => setMethod(backupMethod(t)));
            }}
          />
          {fileName && <span className="help">Selected: {fileName}{method === "passkey" ? " (opens with a passkey)" : ""}</span>}
        </div>
        {method !== "passkey" && (
          <Field label="Password of the backup" type="password" value={password} onChange={setPassword} autoComplete="current-password" name="backup-password" />
        )}
        {replacing && (
          <label className="check">
            <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} />
            <span>Replace the vault stored in this browser with the backup. Keys that exist only in the current vault will be lost.</span>
          </label>
        )}
        <div><button type="submit" className="btn ghost" disabled={!!action.busy || (method !== "passkey" && !password) || (replacing && !agreed)} data-testid="restore-submit">Restore backup</button></div>
        <ActionStatus action={action} />
      </form>
    </section>
  );
}

// ------------------------------------------------------------------ backup gate

function useBackup() {
  const action = useAction();
  const run = () =>
    action.run("Encrypting the backup", async () => {
      const { filename, json } = await exportBackup();
      downloadText(filename, json);
    });
  return { action, run };
}

/** Shown wherever new keys exist that are not in the last exported backup. */
function BackupGate({ children }: { children: ReactNode }) {
  const v = useStore(vault);
  const backup = useBackup();
  if (v.status !== "unlocked") return null;
  if (backupCurrent(v.data)) return <>{children}</>;
  return (
    <Callout tone="warn" title="Export a backup before continuing">
      <div className="stack">
        <span>
          This vault holds keys that are not in any backup file yet. If this browser's storage were cleared after the
          next transaction, the account would be unrecoverable. Export the encrypted backup and keep the file safe.
        </span>
        <div>
          <button type="button" className="btn primary" onClick={() => void backup.run()} disabled={!!backup.action.busy} data-testid="backup-export-gate">
            Export encrypted backup
          </button>
        </div>
        <ActionStatus action={backup.action} />
      </div>
    </Callout>
  );
}

/** For a passkey vault: a backup that does not depend on the passkey. */
function PasswordCopy() {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const action = useAction();
  return (
    <details>
      <summary data-testid="password-copy-section">Export a password-protected copy</summary>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (password.length < 10) return setProblem("Use at least 10 characters. A long passphrase is best.");
          if (password !== confirm) return setProblem("The two passwords do not match.");
          setProblem(null);
          void action.run("Encrypting the copy", async () => {
            const { filename, json } = await exportPasswordBackup(password);
            downloadText(filename, json);
            setPassword("");
            setConfirm("");
          });
        }}
      >
        <p className="muted small prose">
          The ordinary backup of this vault opens only with its passkey. This copy opens with a password instead, in any
          browser, so the keys survive a lost phone or a deleted passkey. Keep the file and the password apart.
        </p>
        <Field label="Password for the copy" type="password" value={password} onChange={setPassword} autoComplete="new-password" name="copy-password" help="At least 10 characters." />
        <Field label="Repeat the password" type="password" value={confirm} onChange={setConfirm} autoComplete="new-password" name="copy-confirm" error={problem} />
        <div><button type="submit" className="btn ghost" disabled={!!action.busy} data-testid="password-copy-export">Export the copy</button></div>
        <ActionStatus action={action} />
      </form>
    </details>
  );
}

function VaultBar({ data, method }: { data: VaultData; method: UnlockMethod }) {
  const backup = useBackup();
  const current = backupCurrent(data);
  return (
    <section className="card tight" aria-label="Vault">
      <div className="card-head">
        <div className="row">
          <h3>Vault</h3>
          <Badge tone="ok">unlocked</Badge>
          <span data-testid="vault-method"><Badge tone="info">{method}</Badge></span>
          <span data-testid="backup-status">{current ? <Badge tone="ok">backup current</Badge> : <Badge tone="warn">keys not backed up</Badge>}</span>
        </div>
        <div className="row">
          <button type="button" className="btn ghost sm" onClick={() => void backup.run()} disabled={!!backup.action.busy} data-testid="backup-export">Export backup</button>
          <button type="button" className="btn ghost sm" onClick={lock} data-testid="vault-lock">Lock</button>
        </div>
      </div>
      <p className="faint small">
        Locks by itself after {AUTO_LOCK_MS / 60000} minutes without input. Keys exist in this page's memory while it is
        unlocked; a browser cannot reliably erase memory, so close the tab when you are done.
      </p>
      <ActionStatus action={backup.action} />
      {method === "passkey" && <PasswordCopy />}
    </section>
  );
}

// ------------------------------------------------------------------ fee wallet

function useFeeWallet(live: Live | null) {
  const tick = useStore(refreshTick);
  const address = useAsync(() => feeAddress(live?.client ?? offlineClient()), [live?.client]);
  const balance = useAsync<bigint | null>(async () => (live ? live.client.getBalanceSingle(await feeLock(live)) : null), [live, tick]);
  return { address: address.data, balance: balance.data ?? null, balanceError: balance.error };
}

function DevFaucet({ live, to, amount, label }: { live: Live; to: () => Promise<ccc.ScriptLike>; amount: bigint; label: string }) {
  const action = useAction();
  if (!__QA_DEVNET__ || !live.devnet) return null;
  return (
    <>
      <button
        type="button"
        className="btn ghost sm"
        disabled={!!action.busy}
        data-testid={`dev-faucet-${label}`}
        onClick={() =>
          void action.run("Dev chain faucet: waiting for a block", async () => {
            const dev = await import("../lib/devnet");
            const hash = await dev.devFaucet(live.client, await to(), amount);
            await waitCommitted(live.client, hash);
            bumpRefresh();
          })
        }
      >
        Dev chain faucet: {formatCkb(amount)} CKB
      </button>
      <ActionStatus action={action} />
    </>
  );
}

function FeeWallet({ live }: { live: Live | null }) {
  const fee = useFeeWallet(live);
  const [showQr, setShowQr] = useState(false);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const action = useAction();
  return (
    <section className="card" aria-labelledby="fee-title" data-testid="fee-wallet">
      <div className="card-head">
        <h3 id="fee-title">Fee wallet</h3>
        <Badge tone="plain">secp256k1, not post-quantum</Badge>
      </div>
      <p className="muted small prose">
        Pays for account creation and for every key or policy change. Fund it with testnet CKB from the{" "}
        <a href="https://faucet.nervos.org" target="_blank" rel="noreferrer noopener">Nervos faucet</a> (opens the faucet's own site;
        this application never contacts it and cannot promise what it grants), or from any testnet wallet.
      </p>
      <KV
        cols={2}
        items={[
          ["Address (testnet)", fee.address ? <span className="hash" key="a"><code className="mono" data-testid="fee-address">{fee.address}</code><CopyButton value={fee.address} label="fee wallet address" /></span> : "deriving"],
          ["Balance", live
            ? <span key="b"><span className="stat" data-testid="fee-balance">{fee.balance === null ? "…" : formatCkb(fee.balance)}</span> <span className="muted small">CKB</span> <Provenance kind="observed" />{fee.balanceError && <span className="error small"> {fee.balanceError}</span>}</span>
            : <span key="b" className="muted" data-testid="fee-balance-unavailable">unavailable: no verified deployment to read it from</span>],
        ]}
      />
      <div className="row">
        <button type="button" className="btn ghost sm" aria-expanded={showQr} onClick={() => setShowQr((s) => !s)}>{showQr ? "Hide QR code" : "Show QR code"}</button>
        {live && <DevFaucet live={live} to={() => feeLock(live)} amount={2000n * CKB} label="fee" />}
      </div>
      {showQr && fee.address && <Qr value={fee.address} label="Fee wallet address as a QR code" />}
      {live && (
        <details>
          <summary>Send from the fee wallet</summary>
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              void action.run("Building the transfer", async () => {
                const value = parseCkb(amount);
                if (value === null) throw new Error("Enter an amount in CKB, for example 100 or 61.5.");
                const lock = await parseTestnetAddress(live, to);
                await approve(live, () => proposeFeeTransfer(live, lock, value, "Send from the fee wallet"));
              });
            }}
          >
            <Field label="To (testnet address)" value={to} onChange={setTo} mono />
            <Field label="Amount (CKB)" value={amount} onChange={setAmount} inputMode="decimal" />
            <div><button type="submit" className="btn ghost" disabled={!!action.busy}>Review transfer</button></div>
            <ActionStatus action={action} />
          </form>
        </details>
      )}
    </section>
  );
}

// ------------------------------------------------------------------ draft account

function Draft({ live, rec }: { live: Live; rec: AccountRecord }) {
  const v = useStore(vault);
  const fee = useFeeWallet(live);
  const capacity = useAsync(() => draftStateCapacity(live, rec.localId), [live, rec.localId]);
  const action = useAction();
  const backedUp = v.status === "unlocked" && backupCurrent(v.data);
  // State cell + the smallest change cell the fee wallet can keep (61 CKB) + fee headroom.
  const needed = capacity.data !== undefined ? capacity.data + 62n * CKB : null;
  const funded = needed !== null && fee.balance !== null && fee.balance >= needed;
  const step = (done: boolean, current: boolean) => `step ${done ? "done" : current ? "current" : "todo"}`;
  const pending = !!rec.pendingCreate;

  return (
    <section className="card accent" aria-labelledby={`d-${rec.localId}`} data-testid="draft-account">
      <div className="card-head">
        <h3 id={`d-${rec.localId}`}>{rec.label}: not created yet</h3>
        <Badge tone="warn">draft</Badge>
      </div>
      <ol className="steps">
        <li className={step(true, false)}>
          <div>
            <h4>Two independent keys generated in this browser</h4>
            <ul className="small muted stack-sm">
              {rec.keys.map((k) => (
                <li key={k.material}>Slot {k.slot}: {algorithmName(k.algorithm, k.suite)}, public material <code className="mono">{k.material.slice(0, 16)}…</code></li>
              ))}
            </ul>
            <p className="faint small">Each key comes from its own draw of the browser's random number generator. Neither is derived from the other or from your password.</p>
          </div>
        </li>
        <li className={step(backedUp, true)}>
          <div>
            <h4>Export an encrypted backup</h4>
            {backedUp ? <p className="small muted">The backup you exported contains these keys.</p> : <BackupGate><span /></BackupGate>}
          </div>
        </li>
        <li className={step(funded, backedUp)}>
          <div>
            <h4>Fund the fee wallet</h4>
            <p className="small muted">
              Creation locks <strong data-testid="draft-capacity">{capacity.data !== undefined ? formatCkb(capacity.data) : "…"} CKB</strong> in the
              state cell for good, plus a small fee. The fee wallet needs at least{" "}
              <strong>{needed !== null ? formatCkb(needed) : "…"} CKB</strong> so that its change cell stays valid; it holds{" "}
              <strong>{fee.balance === null ? "…" : formatCkb(fee.balance)} CKB</strong> (RPC-observed).
            </p>
          </div>
        </li>
        <li className={step(false, backedUp && funded)}>
          <div>
            <h4>Review and create</h4>
            <div className="row">
              <button
                type="button"
                className="btn primary"
                disabled={!backedUp || !funded || !!action.busy}
                data-testid="create-review"
                onClick={() =>
                  void action.run(SIGNING, async () => {
                    if (pending) await settlePendingCreate(live, rec.localId);
                    await approve(live, () => proposeCreate(live, rec.localId));
                  })
                }
              >
                Review the creation transaction
              </button>
              <button type="button" className="btn link" disabled={!!action.busy || pending} onClick={() => void action.run("Discarding", () => discardDraft(rec.localId))}>
                Discard this draft
              </button>
            </div>
            {pending && <p className="small muted">A creation transaction was broadcast earlier and has not been seen confirmed. Reviewing again checks its status first.</p>}
            <ActionStatus action={action} />
          </div>
        </li>
      </ol>
    </section>
  );
}

// ------------------------------------------------------------------ live account

function Staged({ live, rec, view }: { live: Live; rec: AccountRecord; view: AccountView }) {
  const action = useAction();
  const s = rec.staged;
  if (!s || s.kind === "lab-upgrade") return null;
  const text = {
    rotate: { title: `New key for slot ${"slot" in s ? s.slot : ""} is ready`, button: "Review the rotation", build: () => proposeRotate(live, rec.localId, view) },
    "recovery-setup": { title: "Two recovery keys are ready", button: "Review: enable recovery", build: () => proposeRecoverySetup(live, rec.localId, view) },
    "recovery-proposal": { title: "New everyday keys for after the recovery are ready", button: "Review: start recovery", build: () => proposeRecoveryInit(live, rec.localId, view) },
  }[s.kind];
  return (
    <Callout tone="info" title={text.title}>
      <div className="stack">
        <span>The new key material is stored in the vault but not on chain yet.</span>
        <BackupGate>
          <div className="row">
            <button type="button" className="btn primary" disabled={!!action.busy} data-testid="staged-review" onClick={() => void action.run(SIGNING, () => approve(live, text.build))}>
              {text.button}
            </button>
            <button type="button" className="btn link" disabled={!!action.busy} onClick={() => void action.run("Discarding", () => unstage(rec.localId))}>
              Discard the prepared keys
            </button>
          </div>
        </BackupGate>
        <ActionStatus action={action} />
      </div>
    </Callout>
  );
}

function Send({ live, rec, view }: { live: Live; rec: AccountRecord; view: AccountView }) {
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const [all, setAll] = useState(false);
  const action = useAction();
  return (
    <form
      className="stack"
      aria-label="Send CKB"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(SIGNING, async () => {
          const value = all ? "all" : parseCkb(amount);
          if (value === null) throw new Error("Enter an amount in CKB, for example 100 or 61.5.");
          const lock = await parseTestnetAddress(live, to);
          await approve(live, () => proposeSend(live, rec.localId, view, lock, value));
          setAmount("");
        });
      }}
    >
      <Field label="To (testnet address)" value={to} onChange={setTo} mono name="send-to" />
      {!all && <Field label="Amount (CKB)" value={amount} onChange={setAmount} inputMode="decimal" name="send-amount" help="The account pays the fee. Change returns to the account and must be at least 74 CKB, or send everything." />}
      <label className="check">
        <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
        <span>Send everything (the fee is taken from the amount)</span>
      </label>
      <div><button type="submit" className="btn primary" disabled={!!action.busy || view.assets.length === 0} data-testid="send-review">Review the transfer</button></div>
      {view.assets.length === 0 && <p className="faint small">Nothing to send yet: the account holds no CKB besides its state cell.</p>}
      <ActionStatus action={action} />
    </form>
  );
}

function Receive({ live, rec }: { live: Live; rec: AccountRecord }) {
  const [amount, setAmount] = useState("");
  const [showQr, setShowQr] = useState(false);
  const action = useAction();
  const lockHex = rec.identity!.lockScript;
  const address = testnetAddress(lockHex);
  return (
    <div className="stack">
      <KV items={[["Receive address (testnet)", <span className="hash" key="a"><code className="mono" data-testid="account-address">{address}</code><CopyButton value={address} label="account address" /></span>]]} />
      <div className="row">
        <button type="button" className="btn ghost sm" aria-expanded={showQr} onClick={() => setShowQr((s) => !s)}>{showQr ? "Hide QR code" : "Show QR code"}</button>
        <DevFaucet live={live} to={async () => scriptFromPacked(lockHex)} amount={500n * CKB} label="account" />
      </div>
      {showQr && <Qr value={address} label="Account address as a QR code" />}
      <p className="faint small">A deposit must be at least 74 CKB (the size of a cell under this lock).</p>
      <form
        className="stack"
        aria-label="Deposit from the fee wallet"
        onSubmit={(e) => {
          e.preventDefault();
          void action.run("Building the deposit", async () => {
            const value = parseCkb(amount);
            if (value === null) throw new Error("Enter an amount in CKB.");
            const lock = scriptFromPacked(lockHex);
            await approve(live, () => proposeFeeTransfer(live, lock, value, "Deposit from the fee wallet", lock));
            setAmount("");
          });
        }}
      >
        <Field label="Deposit from the fee wallet (CKB)" value={amount} onChange={setAmount} inputMode="decimal" name="deposit-amount" />
        <div><button type="submit" className="btn ghost" disabled={!!action.busy} data-testid="deposit-review">Review the deposit</button></div>
        <ActionStatus action={action} />
      </form>
    </div>
  );
}

function Keys({ live, rec, view }: { live: Live; rec: AccountRecord; view: AccountView }) {
  const action = useAction();
  const s = view.state.parsed;
  const canChange = s.status === 0 && !rec.staged;
  return (
    <div className="stack">
      <p className="muted small prose">
        Rotation replaces one key with a new one of the same algorithm. Each rotation is its own transaction: two
        keys at once would exceed the node's cycle limit. Both current keys must sign, so a rotation is not a way
        back in after losing a key; that is what recovery is for.
      </p>
      <div className="row">
        {s.entries.filter((e) => e.capabilities & 0b10).map((e) => (
          <button
            key={e.slot}
            type="button"
            className="btn ghost"
            disabled={!canChange || !!action.busy}
            data-testid={`rotate-${e.slot}`}
            onClick={() => void action.run("Generating a new key", () => stageRotate(rec.localId, view, e.slot))}
          >
            Rotate slot {e.slot} ({algorithmName(e.algorithm, suiteOf(e))})
          </button>
        ))}
      </div>
      {!canChange && <p className="faint small">{rec.staged ? "Finish or discard the prepared change first." : "Keys cannot change while a recovery is pending."}</p>}
      <ActionStatus action={action} />
      <StateView state={s} manifest={live.manifest} />
    </div>
  );
}

function Recovery({ live, rec, view }: { live: Live; rec: AccountRecord; view: AccountView }) {
  const tip = useStore(chainTip);
  const [delay, setDelay] = useState(DEMO_RECOVERY_DELAY.toString());
  const action = useAction();
  const s = view.state.parsed;
  const run = (label: string, fn: () => Promise<void>) => void action.run(label, fn);

  if (s.status === 1) {
    const need = BigInt(s.recoveryDelay ?? "0");
    const matureAt = view.stateBlock !== null ? view.stateBlock + need : null;
    const remaining = matureAt !== null && tip !== null ? matureAt - (tip + 1n) : null;
    const mature = remaining !== null && remaining <= 0n;
    return (
      <div className="stack" data-testid="recovery-pending">
        <Callout tone="warn" title="Recovery is pending">
          The recovery keys have committed to a new state. It can be finalized once the state cell is {need.toString()}{" "}
          blocks old; the node enforces this, not this page.{" "}
          <span data-testid="recovery-remaining">
            {remaining === null ? "Blocks remaining: unknown." : mature ? "The delay has passed." : `About ${remaining.toString()} more block(s).`}
          </span>
        </Callout>
        {!rec.recovery && <Callout tone="err" title="This vault does not hold the recovery proposal">Finalizing needs the exact proposed state, which is stored when the recovery is started. It can still be cancelled.</Callout>}
        <div className="row">
          <button type="button" className="btn primary" disabled={!mature || !rec.recovery || !!action.busy} data-testid="recovery-finalize" onClick={() => run(SIGNING, () => approve(live, () => proposeRecoveryFinalize(live, rec.localId, view)))}>
            Review: finalize recovery
          </button>
          <button type="button" className="btn ghost" disabled={!!action.busy} data-testid="recovery-cancel" onClick={() => run(SIGNING, () => approve(live, () => proposeRecoveryCancel(live, rec.localId, view)))}>
            Review: cancel recovery
          </button>
        </div>
        <ActionStatus action={action} />
      </div>
    );
  }

  if (s.recoveryDelay === null) {
    const parsed = /^\d{1,6}$/.test(delay) && BigInt(delay) >= 1n ? BigInt(delay) : null;
    return (
      <div className="stack">
        <p className="muted small prose">
          Optional. Recovery adds two more independent keys (ML-DSA-65 and SLH-DSA-SHA2-192s) that can do one thing:
          propose new everyday keys, which take effect only after a delay and can be cancelled meanwhile. It keeps the
          same two-family floor; there is no single-key or classical shortcut. Keep recovery keys somewhere other than
          the everyday keys: in this demo both sets live in one vault, which is convenient and not what you would do
          with real value.
        </p>
        <p className="muted small prose">
          Enabling it is a four-proof transaction and enlarges the state cell, locking more CKB. The account is created
          with two keys first because a creation with four keys does not fit the fee wallet's witness limit.
        </p>
        <Field
          label="Recovery delay (blocks)"
          value={delay}
          onChange={setDelay}
          inputMode="decimal"
          error={parsed === null ? "Enter a whole number of blocks, 1 or more." : null}
          help={`Demo only: ${DEMO_RECOVERY_DELAY} blocks is about a minute on testnet, far too short for real use. A block count is not a guaranteed duration.`}
        />
        <div>
          <button type="button" className="btn ghost" disabled={parsed === null || !!rec.staged || !!action.busy} data-testid="recovery-prepare" onClick={() => run("Generating two recovery keys", () => stageRecoverySetup(rec.localId, parsed!))}>
            Generate recovery keys
          </button>
        </div>
        <ActionStatus action={action} />
      </div>
    );
  }

  const canCancel = everydayCanCancel(s);
  return (
    <div className="stack" data-testid="recovery-enabled">
      <p className="muted small prose">
        Recovery is enabled with a {s.recoveryDelay}-block delay (a demo value). Starting it generates new everyday
        keys and has the recovery keys commit to them.{" "}
        {canCancel
          ? "The everyday keys and the recovery keys can each cancel a pending recovery."
          : "Only the recovery keys can cancel a pending recovery so far."}
      </p>
      {!canCancel && (
        <Callout tone="warn" title="The everyday keys cannot cancel a recovery yet">
          <div className="stack">
            <span>
              If someone else obtained the recovery keys and started a recovery, the everyday keys could move funds out
              but could not stop it. Granting the cancel permission is a second transaction because it cannot fit in
              the one that enabled recovery.
            </span>
            <div>
              <button type="button" className="btn primary" disabled={!!rec.staged || !!action.busy} data-testid="recovery-grant-cancel" onClick={() => run(SIGNING, () => approve(live, () => proposeGrantCancel(live, rec.localId, view)))}>
                Review: let everyday keys cancel
              </button>
            </div>
          </div>
        </Callout>
      )}
      <div>
        <button type="button" className="btn ghost" disabled={!!rec.staged || !!action.busy} data-testid="recovery-start" onClick={() => run("Generating new everyday keys", () => stageRecoveryProposal(rec.localId, view))}>
          Start a recovery
        </button>
      </div>
      <ActionStatus action={action} />
    </div>
  );
}

function Account({ live, rec }: { live: Live; rec: AccountRecord }) {
  const tick = useStore(refreshTick);
  const tip = useStore(chainTip);
  const { data: view, error, loading, reload } = useAsync(() => loadAccount(live, rec), [live, rec.identity?.accountId, tick]);
  const id = rec.identity!.accountId;
  const title = `a-${rec.localId}`;

  if (rec.network !== live.manifest.genesisHash) {
    return <Callout tone="warn" title={`${rec.label} belongs to a different chain`}>It was created on a chain with genesis <code className="mono">{rec.network.slice(0, 16)}…</code> and cannot be used on the connected one.</Callout>;
  }
  if (!view) {
    return (
      <section className="card" aria-labelledby={title}>
        <h3 id={title}>{rec.label}</h3>
        {loading ? <Spinner label="Reading and verifying the account state" /> : (
          <Callout tone="err" title="The account state could not be read">{error} <button type="button" className="btn link" onClick={reload}>Try again</button></Callout>
        )}
      </section>
    );
  }
  const s = view.state.parsed;
  const conf = view.stateBlock !== null && tip !== null && tip >= view.stateBlock ? tip - view.stateBlock + 1n : null;
  return (
    <section className="card accent" aria-labelledby={title} data-testid="account-card">
      <div className="card-head">
        <h3 id={title}>{rec.label}</h3>
        <span className="row">
          <Badge tone={s.status === 0 ? "ok" : "warn"}><span data-testid="account-status">{s.status === 0 ? "live on chain" : "recovery pending"}</span></Badge>
          {rec.kind === "lab" && <Badge tone="warn">lab account</Badge>}
        </span>
      </div>
      <KV
        cols={3}
        items={[
          ["Balance (excluding the state cell)", <span key="b"><span className="stat" data-testid="account-balance">{formatCkb(view.balance)}</span> <span className="muted small">CKB</span><br /><Provenance kind="observed" /></span>],
          ["Locked in the state cell", <span key="c"><span className="stat" data-testid="account-state-capacity">{formatCkb(view.state.capacity)}</span> <span className="muted small">CKB</span><br /><Provenance kind="verified" /></span>],
          ["State sequence", <span key="s"><span className="stat" data-testid="account-sequence">{s.sequence}</span><br /><span className="muted small">{conf === null ? "confirmations unknown" : `${conf.toString()} confirmation(s), node-reported`}</span></span>],
        ]}
      />
      <KV
        items={[
          ["Account ID", <Hash value={id} label="account ID" full key="i" />],
          ["Public page", <a key="p" href={href({ name: "account", accountId: id })} data-testid="public-link">Open the read-only view (shareable, no keys in the link)</a>],
        ]}
      />
      {!holdsAllKeys(rec, s) && <Callout tone="warn" title="This vault does not hold every current key">The on-chain keys changed after this vault (or the backup it came from) was last saved. Operations that need a missing key will be refused.</Callout>}
      <Staged live={live} rec={rec} view={view} />
      {rec.kind === "lab" ? (
        <p className="small">This is a migration lab account. <a href={href({ name: "migration" })}>Continue in the migration lab.</a></p>
      ) : (
        <>
          <details open>
            <summary>Receive</summary>
            <Receive live={live} rec={rec} />
          </details>
          <details open>
            <summary>Send</summary>
            <Send live={live} rec={rec} view={view} />
          </details>
          <details>
            <summary data-testid="keys-section">Keys and policy</summary>
            <Keys live={live} rec={rec} view={view} />
          </details>
          <details>
            <summary data-testid="recovery-section">Recovery</summary>
            <Recovery live={live} rec={rec} view={view} />
          </details>
        </>
      )}
      {rec.txs.length > 0 && (
        <details>
          <summary>Activity recorded by this vault ({rec.txs.length})</summary>
          <ul className="stack-sm small" data-testid="activity">
            {[...rec.txs].reverse().map((t) => (
              <li key={t.hash} className="row">
                <Badge tone="plain">{t.operation ? operationName(t.operation) : "transfer"}</Badge>
                <span>{t.label}</span>
                <Hash value={t.hash} label="transaction hash" href={href({ name: "inspect", txHash: t.hash })} />
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

// ------------------------------------------------------------------ page

function Unlocked({ data, method }: { data: VaultData; method: UnlockMethod }) {
  const d = useStore(deployment);
  const live = d.phase === "live" ? d : null;
  const action = useAction();
  const hasDraft = data.accounts.some((a) => a.kind === "standard" && (!a.identity || a.pendingCreate));
  return (
    <>
      <VaultBar data={data} method={method} />
      {(d.phase === "unavailable" || d.phase === "failed") && (
        <Callout tone="warn" title="Deployment unavailable: accounts cannot be created or used">
          <span data-testid="wallet-unavailable">{d.reason}</span> Your vault and its fee wallet address work; anything that needs the chain is switched off rather than simulated.
        </Callout>
      )}
      {live && data.accounts.map((a) => (a.identity && !a.pendingCreate ? <Account key={a.localId} live={live} rec={a} /> : a.kind === "standard" ? <Draft key={a.localId} live={live} rec={a} /> : null))}
      {!live && data.accounts.length > 0 && (
        <section className="card">
          <h3>Accounts in this vault</h3>
          <ul className="stack-sm small">
            {data.accounts.map((a) => <li key={a.localId}>{a.label}: {a.identity ? <code className="mono">{a.identity.accountId}</code> : "draft"} <span className="faint">(state unavailable)</span></li>)}
          </ul>
        </section>
      )}
      <section className="card" aria-labelledby="new-title">
        <h3 id="new-title">{data.accounts.some((a) => a.kind === "standard") ? "Another account" : "Your first account"}</h3>
        <p className="muted small prose">
          The default account requires ML-DSA-65 <strong>and</strong> SLH-DSA-SHA2-192s for everything. The keys are generated here,
          you export a backup, fund the fee wallet, then review the creation transaction.
        </p>
        <div>
          <button
            type="button"
            className="btn primary"
            disabled={!live || hasDraft || !!action.busy}
            data-testid="create-account"
            onClick={() => live && void action.run("Generating two independent keys", async () => { await draftAccount(live, "standard"); })}
          >
            Create dual-PQ account
          </button>
        </div>
        {!live && <p className="faint small">Unavailable without a verified deployment.</p>}
        {live && hasDraft && <p className="faint small">Finish or discard the draft above first.</p>}
        <ActionStatus action={action} />
      </section>
      <FeeWallet live={live} />
    </>
  );
}

export function Wallet() {
  const v = useStore(vault);
  return (
    <>
      <div className="page-head">
        <span className="eyebrow">Wallet · keys stay in this browser</span>
        <div className="row"><h1>Wallet</h1><DeploymentBadge /></div>
      </div>
      {v.status === "loading" && <div className="card"><Spinner label="Looking for a vault in this browser" /></div>}
      {v.status === "error" && <Callout tone="err" title="A vault cannot be used here">{errorText(v.message)}</Callout>}
      {v.status === "none" && <><CreateVault /><Restore replacing={false} /></>}
      {v.status === "locked" && (
        <>
          <Unlock method={v.method} />
          <details><summary>Restore a different vault from a backup</summary><Restore replacing /></details>
          <details><summary data-testid="vault-reset-section">Cannot unlock? Reset the vault</summary><Reset method={v.method} /></details>
        </>
      )}
      {v.status === "unlocked" && <Unlocked data={v.data} method={v.method} />}
    </>
  );
}
