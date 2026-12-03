import { useState } from "react";
import {
  algorithmName, confirmations, familyName, inspectTransaction, operationName,
  type AccountAction, type Inspection,
} from "@ckb-quantum-account/sdk";
import { Badge, Callout, Hash, KV, Provenance, Spinner, useAsync } from "../components/ui";
import { core } from "../lib/core";
import { explorerTx, formatBytes } from "../lib/format";
import { chainTip, deployment, type Live } from "../lib/network";
import { useStore } from "../lib/store";
import { href, navigate, parseRoute } from "../router";

function HashForm() {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  return (
    <form
      className="card stack"
      onSubmit={(e) => {
        e.preventDefault();
        const route = parseRoute(`#/inspect/${text.trim()}`);
        if (route.name === "not-found") return setError("A transaction hash is 32 bytes of hex (64 characters).");
        navigate(route);
      }}
    >
      <div className="field">
        <label htmlFor="tx-hash">Transaction hash</label>
        <input id="tx-hash" className="mono-in" value={text} onChange={(e) => setText(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={error ? true : undefined} />
        {error && <span className="error">{error}</span>}
      </div>
      <div><button type="submit" className="btn primary">Inspect</button></div>
    </form>
  );
}

function Action({ a }: { a: AccountAction }) {
  const checked = a.proofs.filter((p) => p.valid !== null);
  const allValid = a.proofs.length > 0 && a.proofs.every((p) => p.valid === true);
  return (
    <section className="card" data-testid="inspect-action">
      <div className="card-head">
        <h3><span data-testid="inspect-operation">{operationName(a.operation)}</span> <span className="faint">at sequence {a.sequence}</span></h3>
        {a.problem ? <Badge tone="err">could not be checked</Badge> : allValid ? <Badge tone="ok"><span data-testid="inspect-verdict">all {a.proofs.length} proofs valid</span></Badge> : <Badge tone="err"><span data-testid="inspect-verdict">{checked.filter((p) => p.valid).length} of {a.proofs.length} proofs valid</span></Badge>}
      </div>
      {a.problem && <Callout tone="err" title="This action could not be verified locally"><span className="mono">{a.problem}</span></Callout>}
      <KV
        cols={2}
        items={[
          ["Account", <Hash value={a.accountId} label="account ID" href={href({ name: "account", accountId: a.accountId })} key="a" />],
          ["Envelope", `witness ${a.witnessIndex}, ${formatBytes(a.envelopeBytes)} (AccountWitnessV2)`],
          ["State used for verification", `${a.stateSource} (read from its source transaction, hash recomputed)`],
          [a.operation === 8 ? "Creation root (recomputed)" : "Authorization root (recomputed)", a.root ? <Hash value={a.root} label="root" key="r" /> : "not available"],
        ]}
      />
      {a.proofs.length > 0 && (
        <div className="table-wrap">
          <table data-testid="inspect-proofs">
            <thead><tr><th scope="col" className="num">Slot</th><th scope="col">Proof</th><th scope="col">Algorithm</th><th scope="col">Family</th><th scope="col" className="num">Size</th><th scope="col">Signature</th></tr></thead>
            <tbody>
              {a.proofs.map((p) => (
                <tr key={`${p.kind}-${p.slot}`}>
                  <td className="num">{p.slot}</td>
                  <td>{p.kind === "authorization" ? "authorization (current key)" : "enrollment (new key proves possession)"}</td>
                  <td>{p.algorithm !== undefined ? algorithmName(p.algorithm, p.suite) : "unknown"}</td>
                  <td>{p.family !== undefined ? familyName(p.family) : "unknown"}</td>
                  <td className="num">{p.bytes.toLocaleString("en-US")} B</td>
                  <td data-testid="proof-valid">{p.valid === true ? <Badge tone="ok">valid</Badge> : p.valid === false ? <Badge tone="err">INVALID</Badge> : <span className="faint">{p.note ?? "not checked"}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="faint small">
        <Provenance kind="local" /> The root was rebuilt from the raw transaction and witnesses by the protocol core
        {a.proofs.some((p) => p.kind === "enrollment") && " (enrollment digests by an independent TypeScript implementation of the specification)"}, and every
        signature was checked in this browser with the same libraries the on-chain verifiers are built from. Consensus
        itself is decided by the deployed verifier code, not by this page.
      </p>
    </section>
  );
}

function View({ live, txHash }: { live: Live; txHash: string }) {
  const tip = useStore(chainTip);
  const { data, error, loading } = useAsync<Inspection>(() => inspectTransaction(core, live.client, live.manifest, txHash), [live, txHash]);
  if (loading) return <div className="card"><Spinner label="Fetching the transaction and verifying its proofs" /></div>;
  if (error || !data) return <Callout tone="err" title="Transaction not shown"><span data-testid="inspect-error">{error}</span></Callout>;
  const conf = confirmations(data.blockNumber, tip);
  return (
    <>
      <section className="card accent" aria-labelledby="tx-sum" data-testid="inspect-summary">
        <div className="card-head">
          <h3 id="tx-sum">Transaction</h3>
          <span className="row">
            <Badge tone="ok"><span data-testid="hash-verified">hash verified locally</span></Badge>
            <Badge tone={data.status === "committed" ? "ok" : "warn"} pending={data.status !== "committed"}>{data.status}</Badge>
          </span>
        </div>
        <KV
          cols={3}
          items={[
            ["Block", <span key="b">{data.blockNumber?.toString() ?? "not in a block"} <Provenance kind="observed" /></span>],
            ["Confirmations", <span key="c" data-testid="inspect-confirmations">{conf ?? "unknown"}</span>],
            ["Size", formatBytes(data.bytes)],
            ["Inputs / outputs", `${data.inputs} / ${data.outputs}`],
            ["Witness sizes", data.witnessBytes.map((b) => b.toLocaleString("en-US")).join(" / ") + " B"],
            ["Explorer", live.devnet ? "not available on the local dev chain" : <a key="e" href={explorerTx(data.txHash)} target="_blank" rel="noreferrer noopener">testnet explorer</a>],
          ]}
        />
      </section>
      {data.actions.length === 0 ? (
        <Callout tone="info" title="No Quantum Account action in this transaction">
          None of its cells use the deployed account kernel, so there is nothing to decode. (A plain transfer that funds an account looks like this.)
        </Callout>
      ) : (
        data.actions.map((a) => <Action key={`${a.accountId}-${a.witnessIndex}`} a={a} />)
      )}
    </>
  );
}

export function Inspect({ txHash }: { txHash: string }) {
  const d = useStore(deployment);
  return (
    <>
      <div className="page-head">
        <span className="eyebrow">Transaction inspector · read-only</span>
        <h1>Inspect</h1>
        {txHash ? <p className="mono muted">{txHash}</p> : <p className="lead">Decode an account transaction and re-check every proof in your own browser.</p>}
      </div>
      {!txHash ? (
        <HashForm />
      ) : d.phase === "live" ? (
        <View live={d} txHash={txHash} />
      ) : d.phase === "loading" || d.phase === "connecting" ? (
        <div className="card"><Spinner label="Verifying the deployment" /></div>
      ) : (
        <Callout tone="warn" title="This transaction cannot be inspected">
          <span data-testid="inspect-unavailable">{d.reason}</span> Without a verified deployment the kernel that defines an account transaction is unknown.
        </Callout>
      )}
    </>
  );
}
