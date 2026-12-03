import { useState } from "react";
import { ccc } from "@ckb-ccc/core";
import {
  confirmations, findAccount, listAssets, operationName, stateHistory, testnetAddress,
  type FoundAccount, type History,
} from "@ckb-quantum-account/sdk";
import { StateView } from "../components/StateView";
import { Badge, Callout, CopyButton, Hash, KV, Provenance, Spinner, useAsync } from "../components/ui";
import { core } from "../lib/core";
import { explorerAddress, explorerTx, formatCkb } from "../lib/format";
import { chainTip, deployment, type Live } from "../lib/network";
import { useStore } from "../lib/store";
import { href, navigate, parseRoute } from "../router";

interface PublicData {
  found: FoundAccount;
  /** RPC-observed */
  balance: bigint;
  cells: number;
  history: History;
}

async function load(live: Live, accountId: string): Promise<PublicData> {
  const found = await findAccount(core, live.client, live.manifest, accountId);
  const assets = await listAssets(live.client, found.identity);
  const history = await stateHistory(core, live.client, found.identity, found.state.outPoint);
  return { found, balance: assets.reduce((s, c) => s + c.cellOutput.capacity, 0n), cells: assets.length, history };
}

function IdForm() {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  return (
    <form
      className="card stack"
      onSubmit={(e) => {
        e.preventDefault();
        const route = parseRoute(`#/account/${text.trim()}`);
        if (route.name === "not-found") return setError("An account ID is 32 bytes of hex (64 characters).");
        navigate(route);
      }}
    >
      <div className="field">
        <label htmlFor="acct-id">Account ID</label>
        <input id="acct-id" className="mono-in" value={text} onChange={(e) => setText(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={error ? true : undefined} />
        {error ? <span className="error">{error}</span> : <span className="help">The hash of the account's state type script. It is public and safe to share.</span>}
      </div>
      <div><button type="submit" className="btn primary">View account</button></div>
    </form>
  );
}

function View({ live, accountId }: { live: Live; accountId: string }) {
  const tip = useStore(chainTip);
  const { data, error, loading, reload } = useAsync(() => load(live, accountId), [live, accountId]);
  if (loading && !data) return <div className="card"><Spinner label="Reading and verifying the account state" /></div>;
  if (error || !data) {
    return (
      <Callout tone="err" title="Account not shown">
        <span data-testid="account-error">{error}</span> Nothing is displayed in its place. <button type="button" className="btn link" onClick={reload}>Try again</button>
      </Callout>
    );
  }
  const { found, history } = data;
  const s = found.state.parsed;
  const address = testnetAddress(found.identity.lockScript);
  const stateTx = found.state.outPoint.txHash;
  const head = history.records[0];
  const conf = confirmations(head?.blockNumber, tip);
  const share = `${location.origin}${location.pathname}${href({ name: "account", accountId })}`;

  return (
    <>
      <section className="card accent" aria-labelledby="pub-status" data-testid="public-account">
        <div className="card-head">
          <h3 id="pub-status">State</h3>
          <span className="row">
            <Badge tone={s.status === 0 ? "ok" : "warn"}><span data-testid="public-status">{s.status === 0 ? "ACTIVE" : "RECOVERY PENDING"}</span></Badge>
            <button type="button" className="btn ghost sm" onClick={reload} disabled={loading}>{loading ? "Refreshing" : "Refresh"}</button>
          </span>
        </div>
        <KV
          cols={3}
          items={[
            ["Sequence", <span className="stat" data-testid="public-sequence" key="s">{s.sequence}</span>],
            ["Security floor", <span key="f"><span className="stat">{s.floorMinPq}</span> <span className="muted small">distinct PQ families, can never decrease</span></span>],
            ["Balance (excluding the state cell)", <span key="b"><span className="stat" data-testid="public-balance">{formatCkb(data.balance)}</span> <span className="muted small">CKB in {data.cells} cell(s)</span><br /><Provenance kind="observed" /></span>],
            ["State cell capacity", <span key="c"><span data-testid="public-state-capacity">{formatCkb(found.state.capacity)}</span> CKB locked</span>],
            ["Recovery", s.recoveryDelay ? `enabled, ${s.recoveryDelay}-block delay` : "not enabled"],
            ["Confirmations of this state", <span key="n">{conf === null ? "unknown" : conf} <Provenance kind="observed" /></span>],
          ]}
        />
        <Callout tone="ok" title="Independently verified in this browser">
          The state cell was read from transaction <Hash value={stateTx} label="state transaction hash" href={href({ name: "inspect", txHash: stateTx })} /> whose
          hash was recomputed locally; the account ID is the hash of its type script; the state bytes were parsed by the
          protocol core. That it is the <em>latest</em> state, its confirmations and the balance are what the RPC node
          reports.
        </Callout>
      </section>

      <section className="card" aria-labelledby="pub-id">
        <h3 id="pub-id">Identity</h3>
        <KV
          items={[
            ["Account ID", <Hash value={found.identity.accountId} label="account ID" full key="i" />],
            ["Receive address (testnet)", <span className="hash" key="a"><code className="mono">{address}</code><CopyButton value={address} label="address" /></span>],
            ["Full lock script (packed bytes)", <Hash value={`0x${found.identity.lockScript}`} label="lock script bytes" full key="l" />],
            ["State type script (packed bytes)", <Hash value={`0x${found.identity.typeScript}`} label="type script bytes" full key="t" />],
            ["Share link (no secrets)", <span className="hash" key="h"><code className="mono">{share}</code><CopyButton value={share} label="share link" /></span>],
          ]}
        />
        {!live.devnet && <p className="small"><a href={explorerAddress(address)} target="_blank" rel="noreferrer noopener">Open the address in the testnet explorer</a></p>}
      </section>

      <section className="card" aria-labelledby="pub-policy">
        <h3 id="pub-policy">Keys and policy</h3>
        <StateView state={s} manifest={live.manifest} />
      </section>

      <section className="card" aria-labelledby="pub-history">
        <div className="card-head">
          <h3 id="pub-history">State history</h3>
          {history.complete ? <Badge tone="ok">complete back to creation</Badge> : <Badge tone="warn">incomplete: the node did not return every transaction</Badge>}
        </div>
        <p className="muted small">Walked backwards through the chain of state cells. Every transaction's hash was recomputed here; block numbers are node-reported.</p>
        <div className="table-wrap">
          <table data-testid="public-history">
            <thead><tr><th scope="col" className="num">Seq</th><th scope="col">Operation</th><th scope="col">Transaction</th><th scope="col" className="num">Block</th><th scope="col" className="num">Confirmations</th></tr></thead>
            <tbody>
              {history.records.map((r) => (
                <tr key={r.outPoint.txHash}>
                  <td className="num">{r.parsed.sequence}</td>
                  <td>{operationName(r.operation)}</td>
                  <td>
                    <Hash value={r.outPoint.txHash} label="transaction hash" href={href({ name: "inspect", txHash: r.outPoint.txHash })} />
                    {!live.devnet && <> <a className="small" href={explorerTx(r.outPoint.txHash)} target="_blank" rel="noreferrer noopener">explorer</a></>}
                  </td>
                  <td className="num">{r.blockNumber?.toString() ?? "unconfirmed"}</td>
                  <td className="num">{confirmations(r.blockNumber, tip) ?? "unknown"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="faint small">Spends do not change the state and are not part of this chain; the node's indexer history for plain cells is not shown here.</p>
      </section>
    </>
  );
}

export function AccountPublic({ accountId }: { accountId: string }) {
  const d = useStore(deployment);
  return (
    <>
      <div className="page-head">
        <span className="eyebrow">Public account view · read-only</span>
        <h1>Account</h1>
        {accountId ? <p className="mono muted">{ccc.hexFrom(`0x${accountId}`)}</p> : <p className="lead">Look at any account's keys, policy and history. No vault or key is needed.</p>}
      </div>
      {!accountId ? (
        <IdForm />
      ) : d.phase === "live" ? (
        <View live={d} accountId={accountId} />
      ) : d.phase === "loading" || d.phase === "connecting" ? (
        <div className="card"><Spinner label="Verifying the deployment" /></div>
      ) : (
        <Callout tone="warn" title="This account cannot be shown">
          <span data-testid="account-unavailable">{d.reason}</span> Without a verified deployment there is no chain to read the account from, and nothing is shown in its place.
        </Callout>
      )}
    </>
  );
}
