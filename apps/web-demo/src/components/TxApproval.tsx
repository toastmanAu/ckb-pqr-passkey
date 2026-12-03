import { useEffect, useRef } from "react";
import { explorerTx, formatBytes, formatCkb, formatCycles } from "../lib/format";
import { chainTip, deployment } from "../lib/network";
import { useStore } from "../lib/store";
import { approval, approveAndBroadcast, describeOutputs, dismiss, rawTransactionJson } from "../lib/txflow";
import { href } from "../router";
import { Badge, Callout, Hash, Spinner } from "./ui";

/** The approval screen every transaction passes through before it can be broadcast. */
export function TxApproval() {
  const active = useStore(approval);
  const tip = useStore(chainTip);
  const d = useStore(deployment);
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (active && !el.open) el.showModal();
    if (!active && el.open) el.close();
  }, [active]);

  if (!active) return <dialog ref={ref} className="sheet" aria-hidden="true" />;
  const { proposal: p, flow } = active;
  const outputs = describeOutputs(p);
  const size = p.tx.toBytes().length;
  const locked = flow.step === "sending" || flow.step === "pending";
  const devnet = d.phase === "live" && d.devnet;
  const delta = p.stateCapacity && p.stateCapacity.before !== null ? p.stateCapacity.after - p.stateCapacity.before : null;

  return (
    <dialog
      ref={ref}
      className="sheet"
      aria-labelledby="approval-title"
      data-testid="approval"
      onCancel={(e) => {
        e.preventDefault();
        dismiss();
      }}
    >
      <div className="sheet-in">
        <div className="stack-sm">
          <span className="eyebrow">Review before broadcasting</span>
          <h2 id="approval-title">{p.title}</h2>
          <p className="muted small">{p.explanation}</p>
        </div>

        <div>
          <div className="amount-row">
            <span>Operation</span>
            <span className="v" data-testid="approval-operation">{p.operation}</span>
          </div>
          {p.stateCapacity && (
            <div className="amount-row">
              <span>
                Capacity locked in the state cell
                <br />
                <span className="faint small">cannot be withdrawn in this protocol version</span>
              </span>
              <span className="v" data-testid="approval-state-capacity">
                {formatCkb(p.stateCapacity.after)} CKB
                {delta !== null && delta > 0n && <><br /><span className="faint small">+{formatCkb(delta)} CKB added now</span></>}
                {delta !== null && delta === 0n && <><br /><span className="faint small">unchanged</span></>}
              </span>
            </div>
          )}
          <div className="amount-row">
            <span>
              Network fee
              <br />
              <span className="faint small">paid by the {p.feePayer}; inputs proven locally minus outputs</span>
            </span>
            <span className="v" data-testid="approval-fee">{formatCkb(p.fee)} CKB</span>
          </div>
          <div className="amount-row">
            <span>Transaction size</span>
            <span className="v">{formatBytes(size)} <span className="faint small">({size.toLocaleString("en-US")} bytes)</span></span>
          </div>
          <div className="amount-row">
            <span>
              Node dry run
              <br />
              <span className="faint small">test_tx_pool_accept: all scripts and pool rules, nothing broadcast</span>
            </span>
            <span className="v" data-testid="approval-dryrun">
              {flow.step === "checking" && <Spinner label="Checking" />}
              {flow.step === "refused" && <Badge tone="err">refused</Badge>}
              {"cycles" in flow && <>accepted, {formatCycles(flow.cycles)} cycles</>}
              {(flow.step === "pending" || flow.step === "confirmed") && "accepted"}
              {flow.step === "failed" && "—"}
            </span>
          </div>
        </div>

        <div className="stack-sm">
          <h4>Outputs</h4>
          <div>
            {outputs.map((o) => (
              <div className="out-row" key={o.index}>
                <div className="row">
                  <Badge tone={o.role === "recipient" ? "info" : "plain"}>{o.role}</Badge>
                  <span className="row-end v"><strong>{formatCkb(o.capacity)} CKB</strong></span>
                </div>
                <code className="mono faint">{o.address}</code>
              </div>
            ))}
          </div>
        </div>

        <details>
          <summary>Raw transaction (JSON)</summary>
          <pre className="raw" tabIndex={0} aria-label="Raw transaction JSON">{rawTransactionJson(p.tx)}</pre>
        </details>

        {flow.step === "refused" && (
          <Callout tone="err" title="The node's dry run refused this transaction, so it will not be broadcast">
            <span className="mono">{flow.message}</span>
          </Callout>
        )}
        {flow.step === "sending" && <Spinner label="Broadcasting" />}
        {flow.step === "pending" && (
          <Callout tone="info" title="Broadcast. Waiting for a block." role="status">
            <div className="stack-sm">
              <span>Node status: <Badge pending tone="info">{flow.status}</Badge></span>
              <Hash value={flow.txHash} label="transaction hash" />
            </div>
          </Callout>
        )}
        {flow.step === "confirmed" && (
          <Callout tone="ok" title="Confirmed" role="status">
            <div className="stack-sm" data-testid="approval-confirmed">
              <span>
                Block {flow.result.blockNumber.toString()}
                {tip !== null && tip >= flow.result.blockNumber && <>, {(tip - flow.result.blockNumber + 1n).toString()} confirmation(s) (node-reported)</>}
              </span>
              <Hash value={flow.result.txHash} label="transaction hash" />
              <span className="row">
                <a href={href({ name: "inspect", txHash: flow.result.txHash })} onClick={dismiss}>Inspect and verify proofs</a>
                {!devnet && <a href={explorerTx(flow.result.txHash)} target="_blank" rel="noreferrer noopener">Explorer</a>}
              </span>
            </div>
          </Callout>
        )}
        {flow.step === "failed" && (
          <Callout tone="err" title={flow.txHash ? "Broadcast, but not confirmed" : "Not broadcast"}>
            <span className="mono">{flow.message}</span>
          </Callout>
        )}
      </div>
      <div className="sheet-foot">
        {flow.step === "confirmed" || flow.step === "failed" ? (
          <button type="button" className="btn primary" onClick={dismiss} data-testid="approval-done">Done</button>
        ) : (
          <>
            <button type="button" className="btn ghost" onClick={dismiss} disabled={locked}>Cancel</button>
            <button
              type="button"
              className="btn primary"
              disabled={flow.step !== "ready"}
              onClick={() => void approveAndBroadcast()}
              data-testid="approval-broadcast"
            >
              Approve and broadcast
            </button>
          </>
        )}
      </div>
    </dialog>
  );
}
