import { useState } from "react";
import {
  algorithmName, buildMigrationReceipt, confirmations, familyName, operationName, suiteOf,
  type MigrationReceipt,
} from "@ckb-quantum-account/sdk";
import { ActionStatus, Badge, Callout, Hash, KV, Provenance, Spinner, downloadText, useAction, useAsync } from "../components/ui";
import { formatCkb, parseCkb } from "../lib/format";
import { bumpRefresh, chainTip, deployment, refreshTick, type Live } from "../lib/network";
import { useStore } from "../lib/store";
import { requestApproval, type Proposal } from "../lib/txflow";
import {
  CKB, alternateVerifier, draftAccount, hasVerifier, loadAccount, proposeCreate, proposeLabFinalSpend, proposeLabFund,
  proposeLabUpgrade, proposeVerifierReplace, setByName, settlePendingCreate, stageLabUpgrade, unstage,
  type AccountView,
} from "../lib/wallet";
import { href } from "../router";
import { backupCurrent, exportBackup, vault, type AccountRecord } from "../vault/session";

const SIGNING = "Building and signing (SLH-DSA signatures take a few seconds)";
const UPGRADES = [
  { slot: 1, set: "ML-DSA-87" },
  { slot: 2, set: "SLH-DSA-SHA2-256s" },
] as const;

async function approve(live: Live, build: () => Promise<Proposal>): Promise<void> {
  await requestApproval(live.client, await build());
  bumpRefresh();
}

function Gated({ title, children }: { title: string; children: string }) {
  return (
    <li className="step gated">
      <div>
        <div className="row"><h4>{title}</h4><Badge tone="warn">not available in this build</Badge></div>
        <p className="small">{children}</p>
      </div>
    </li>
  );
}

function BackupFirst({ children }: { children: React.ReactNode }) {
  const v = useStore(vault);
  const action = useAction();
  if (v.status !== "unlocked") return null;
  if (backupCurrent(v.data)) return <>{children}</>;
  return (
    <div className="stack-sm">
      <p className="small">New keys are in the vault but not in a backup file yet.</p>
      <div>
        <button type="button" className="btn primary sm" data-testid="lab-backup" disabled={!!action.busy} onClick={() => void action.run("Encrypting the backup", async () => { const b = await exportBackup(); downloadText(b.filename, b.json); })}>
          Export encrypted backup
        </button>
      </div>
      <ActionStatus action={action} />
    </div>
  );
}

function receiptOf(live: Live, rec: AccountRecord, tip: bigint | null): MigrationReceipt {
  const lab = rec.lab!;
  const id = rec.identity!;
  return buildMigrationReceipt({
    network: live.devnet ? "ckb-devnet (local development chain, not testnet)" : "ckb-testnet",
    genesisHash: `0x${live.manifest.genesisHash}`,
    accountId: id.accountId,
    lockScript: id.lockScript,
    typeScript: id.typeScript,
    asset: lab.asset && {
      originalOutPoint: { txHash: lab.asset.txHash, index: lab.asset.index },
      capacityShannons: lab.asset.capacity,
      lockScript: id.lockScript,
      fundingBlockNumber: lab.asset.blockNumber,
    },
    steps: lab.steps,
    finalSpend: lab.finalSpend && lab.asset && { ...lab.finalSpend, spentOutPoint: { txHash: lab.asset.txHash, index: lab.asset.index } },
    tipAtExport: tip?.toString() ?? null,
    notes: [
      "Stages F0 (P-256 only) and F1 (P-256 AND ML-DSA) were not run: this build has no P-256/WebAuthn verifier.",
      "Block numbers and hashes are as reported by the RPC node at the time of each step; transaction hashes were computed locally before broadcast.",
      "This file contains public data only.",
    ],
  });
}

function LabRun({ live, rec }: { live: Live; rec: AccountRecord }) {
  const tick = useStore(refreshTick);
  const tip = useStore(chainTip);
  const action = useAction();
  const [amount, setAmount] = useState("200");
  const created = !!rec.identity && !rec.pendingCreate;
  const view = useAsync<AccountView | null>(() => (created ? loadAccount(live, rec) : Promise.resolve(null)), [live, created, rec.localId, tick]);
  const lab = rec.lab!;
  const asset = lab.asset;
  // RPC-observed: is the original cell still unspent at its original out point?
  const assetLive = useAsync<boolean | null>(
    async () => (asset ? !!(await live.client.getCellLiveNoCache({ txHash: asset.txHash, index: asset.index }, false)) : null),
    [live, asset?.txHash, tick],
  );
  const state = view.data?.state.parsed;
  const run = (label: string, fn: () => Promise<void>) => void action.run(label, fn);
  const entry = (slot: number) => state?.entries.find((e) => e.slot === slot);
  const upgraded = (u: (typeof UPGRADES)[number]) => {
    const e = entry(u.slot);
    return !!e && algorithmName(e.algorithm, suiteOf(e)) === u.set;
  };
  const nextUpgrade = UPGRADES.find((u) => !upgraded(u));
  const replaceable = state?.entries.map((e) => ({ e, alt: alternateVerifier(live.manifest, e) })).find((x) => x.alt);
  const cls = (done: boolean, current: boolean) => `step ${done ? "done" : current ? "current" : "todo"}`;
  const upgradesDone = !nextUpgrade || UPGRADES.every((u) => upgraded(u) || !hasVerifier(live.manifest, setByName(u.set)));
  const busy = !!action.busy;

  return (
    <>
      <section className="card warn" aria-labelledby="lab-run">
        <div className="card-head">
          <h3 id="lab-run">{rec.label}</h3>
          <Badge tone="warn">lab account, never for real funds</Badge>
        </div>
        <ol className="steps" data-testid="lab-steps">
          <Gated title="F0: a P-256-only account (quantum-vulnerable)">The classical starting point needs a P-256/WebAuthn verifier, which does not exist in this build. It is not simulated.</Gated>
          <Gated title="F1: add ML-DSA next to P-256">Depends on F0. Not simulated.</Gated>

          <li className={cls(created, true)}>
            <div>
              <h4>F2: create the dual-PQ lab account (ML-DSA-65 AND SLH-DSA-SHA2-192s)</h4>
              {created ? (
                <p className="small muted">Created. Account <Hash value={rec.identity!.accountId} label="lab account ID" href={href({ name: "account", accountId: rec.identity!.accountId })} /></p>
              ) : (
                <BackupFirst>
                  <div>
                    <button type="button" className="btn primary" disabled={busy} data-testid="lab-create" onClick={() => run(SIGNING, async () => { if (rec.pendingCreate) await settlePendingCreate(live, rec.localId); await approve(live, () => proposeCreate(live, rec.localId)); })}>
                      Review the creation transaction
                    </button>
                  </div>
                </BackupFirst>
              )}
            </div>
          </li>

          <li className={cls(!!asset, created)}>
            <div>
              <h4>Fund one ordinary asset cell</h4>
              {asset ? (
                <KV
                  items={[
                    ["Original out point", <span key="o" className="mono" data-testid="lab-outpoint">{asset.txHash}:{asset.index}</span>],
                    ["Capacity", `${formatCkb(BigInt(asset.capacity))} CKB`],
                    ["Still unspent at this out point", <span key="l" className="row"><span data-testid="lab-asset-live">{assetLive.data === null || assetLive.data === undefined ? "unknown" : assetLive.data ? "yes" : "no (spent)"}</span><Provenance kind="observed" /></span>],
                  ]}
                />
              ) : (
                created && (
                  <form className="stack" onSubmit={(e) => { e.preventDefault(); run("Building the funding transfer", async () => { const v = parseCkb(amount); if (v === null || v < 100n * CKB) throw new Error("Enter at least 100 CKB so the cell can pay its own final fee."); await approve(live, () => proposeLabFund(live, rec.localId, v)); }); }}>
                    <div className="field">
                      <label htmlFor="lab-amount">Amount from the fee wallet (CKB)</label>
                      <input id="lab-amount" value={amount} inputMode="decimal" onChange={(e) => setAmount(e.target.value)} />
                      <span className="help">This one cell is what the lab watches: its out point and lock must stay the same through every change below.</span>
                    </div>
                    <div><button type="submit" className="btn primary" disabled={busy} data-testid="lab-fund">Review the funding transfer</button></div>
                  </form>
                )
              )}
            </div>
          </li>

          {UPGRADES.map((u) => {
            const available = hasVerifier(live.manifest, setByName(u.set));
            if (!available) return <Gated key={u.set} title={`Stronger parameters: slot ${u.slot} → ${u.set}`}>The verified deployment lists no verifier for this parameter set.</Gated>;
            const done = upgraded(u);
            const current = !!asset && nextUpgrade === u;
            const staged = rec.staged?.kind === "lab-upgrade" && rec.staged.slot === u.slot;
            return (
              <li key={u.set} className={cls(done, current)}>
                <div>
                  <h4>Stronger parameters: slot {u.slot} → {u.set}</h4>
                  <p className="small">One key per transaction: the current policy authorizes, the new key proves possession. The asset cell is not an input.</p>
                  {current && !done && view.data && (
                    staged ? (
                      <BackupFirst>
                        <div className="row">
                          <button type="button" className="btn primary" disabled={busy} data-testid={`lab-upgrade-review-${u.slot}`} onClick={() => run(SIGNING, () => approve(live, () => proposeLabUpgrade(live, rec.localId, view.data!)))}>Review the upgrade</button>
                          <button type="button" className="btn link" disabled={busy} onClick={() => run("Discarding", () => unstage(rec.localId))}>Discard the prepared key</button>
                        </div>
                      </BackupFirst>
                    ) : (
                      <div>
                        <button type="button" className="btn ghost" disabled={busy || !!rec.staged} data-testid={`lab-upgrade-${u.slot}`} onClick={() => run("Generating the new key", () => stageLabUpgrade(rec.localId, view.data!, u.slot, u.set))}>
                          Generate the {u.set} key
                        </button>
                      </div>
                    )
                  )}
                </div>
              </li>
            );
          })}

          {replaceable && view.data ? (
            <li className={cls(false, !!asset && upgradesDone && !lab.finalSpend)}>
              <div>
                <h4>Replace a verifier with another pinned build</h4>
                <p className="small">The deployment lists a second build ({replaceable.alt!.name}) for slot {replaceable.e.slot}. This step has not been exercised by this build's tests.</p>
                <div>
                  <button type="button" className="btn ghost" disabled={busy || !asset || !!lab.finalSpend} onClick={() => run(SIGNING, () => approve(live, () => proposeVerifierReplace(live, rec.localId, view.data!, replaceable.e.slot)))}>Review the verifier replacement</button>
                </div>
              </div>
            </li>
          ) : (
            <Gated title="Replace a verifier with another pinned build">The verified deployment lists only one verifier build per algorithm, so there is nothing to replace it with. Same identity, new code hash: not demonstrated here.</Gated>
          )}

          <li className={cls(!!lab.finalSpend, !!asset && upgradesDone)}>
            <div>
              <h4>Spend the original cell under the final policy</h4>
              {lab.finalSpend ? (
                <p className="small muted">Spent in <Hash value={lab.finalSpend.txHash} label="final spend transaction" href={href({ name: "inspect", txHash: lab.finalSpend.txHash })} />. The cell kept its out point and lock through {lab.steps.length - 1} state change(s).</p>
              ) : (
                asset && upgradesDone && view.data && (
                  <div>
                    <button type="button" className="btn primary" disabled={busy} data-testid="lab-final-spend" onClick={() => run(SIGNING, () => approve(live, () => proposeLabFinalSpend(live, rec.localId, view.data!)))}>Review the final spend</button>
                  </div>
                )
              )}
            </div>
          </li>
        </ol>
        {view.loading && !view.data && created && <Spinner label="Reading the lab account" />}
        {view.error && <Callout tone="err" title="The lab account could not be read">{view.error}</Callout>}
        <ActionStatus action={action} />
      </section>

      {state && (
        <section className="card" aria-labelledby="lab-state">
          <h3 id="lab-state">State now</h3>
          <KV
            cols={3}
            items={[
              ["Sequence", <span className="stat" key="s" data-testid="lab-sequence">{state.sequence}</span>],
              ["Slot 1", <span key="1" data-testid="lab-slot-1">{entry(1) ? `${algorithmName(entry(1)!.algorithm, suiteOf(entry(1)!))} · ${familyName(entry(1)!.family)}` : "none"}</span>],
              ["Slot 2", <span key="2" data-testid="lab-slot-2">{entry(2) ? `${algorithmName(entry(2)!.algorithm, suiteOf(entry(2)!))} · ${familyName(entry(2)!.family)}` : "none"}</span>],
            ]}
          />
        </section>
      )}

      {lab.steps.length > 0 && rec.identity && (
        <section className="card" aria-labelledby="lab-receipt">
          <div className="card-head">
            <h3 id="lab-receipt">Migration receipt</h3>
            {lab.finalSpend ? <Badge tone="ok">complete</Badge> : <Badge tone="plain">in progress</Badge>}
          </div>
          <div className="table-wrap">
            <table data-testid="lab-receipt-table">
              <thead><tr><th scope="col" className="num">Seq</th><th scope="col">Step</th><th scope="col">Operation</th><th scope="col">Transaction</th><th scope="col" className="num">Confirmations</th></tr></thead>
              <tbody>
                {lab.steps.map((s) => (
                  <tr key={s.txHash}>
                    <td className="num">{s.sequence}</td>
                    <td>{s.label}</td>
                    <td>{operationName(s.operation)}</td>
                    <td><Hash value={s.txHash} label="transaction hash" href={href({ name: "inspect", txHash: s.txHash })} /></td>
                    <td className="num">{confirmations(s.blockNumber, tip) ?? "unknown"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted small">Transaction hashes, the original out point, the full lock bytes, every state out point and the block evidence, as one JSON file. No keys, no password.</p>
          <div>
            <button type="button" className="btn ghost" data-testid="lab-receipt-download" onClick={() => downloadText(`migration-receipt-${rec.identity!.accountId.slice(0, 12)}.json`, JSON.stringify(receiptOf(live, rec, tip), null, 2))}>
              Download the receipt (JSON)
            </button>
          </div>
        </section>
      )}
    </>
  );
}

export function Migration() {
  const d = useStore(deployment);
  const v = useStore(vault);
  const action = useAction();
  const live = d.phase === "live" ? d : null;
  const labs = v.status === "unlocked" ? v.data.accounts.filter((a) => a.kind === "lab") : [];
  const active = labs.find((a) => !a.lab?.finalSpend) ?? labs[labs.length - 1];
  return (
    <>
      <div className="page-head">
        <span className="eyebrow">Educational migration lab</span>
        <h1>Change the cryptography, keep the cell</h1>
        <p className="lead">
          A separate, clearly marked lab account. One funded cell stays at the same out point under the same lock
          while the account behind it moves to stronger keys, and is spent only at the end.
        </p>
      </div>

      <Callout tone="warn" title="What this build can and cannot show">
        The classical stages F0 and F1 are <strong>not available in this build</strong> (no P-256/WebAuthn verifier exists), and
        they are not simulated. The post-quantum stages run as real transactions when the verified deployment has the
        verifiers they need.
      </Callout>

      {!live ? (
        <Callout tone="warn" title="The lab is unavailable">
          <span data-testid="lab-unavailable">{d.phase === "unavailable" || d.phase === "failed" ? d.reason : "Verifying the deployment."}</span> No lab transaction, hash or receipt is shown without a verified deployment.
        </Callout>
      ) : v.status !== "unlocked" ? (
        <Callout tone="info" title="The lab needs your vault">
          Lab keys are generated and kept in the encrypted vault, and its fees come from the vault's fee wallet. <a href={href({ name: "wallet" })}>Create or unlock the vault</a>, fund the fee wallet, then come back.
        </Callout>
      ) : active ? (
        <LabRun live={live} rec={active} />
      ) : (
        <section className="card accent">
          <h3>Start a lab run</h3>
          <p className="muted small prose">Generates two fresh keys for a new lab account. Its state cell locks 695 CKB from the fee wallet, like any account, and the funded asset cell returns to the fee wallet at the end.</p>
          <div>
            <button type="button" className="btn primary" data-testid="lab-start" disabled={!!action.busy} onClick={() => void action.run("Generating two independent keys", async () => { await draftAccount(live, "lab"); })}>
              Start a lab run
            </button>
          </div>
          <ActionStatus action={action} />
        </section>
      )}
      {live && v.status === "unlocked" && active?.lab?.finalSpend && (
        <div>
          <button type="button" className="btn ghost" disabled={!!action.busy} onClick={() => void action.run("Generating two independent keys", async () => { await draftAccount(live, "lab"); })}>
            Start another lab run
          </button>
        </div>
      )}
    </>
  );
}
