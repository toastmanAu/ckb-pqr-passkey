import { useState } from "react";
import { checkRpcUrl, chainTip, connect, customRpc, deployment, probeCandidates, setCustomRpc } from "../lib/network";
import { useStore } from "../lib/store";
import { Badge, Callout, Field, Hash, KV, Provenance, Spinner, useAction } from "./ui";

export function DeploymentBadge() {
  const d = useStore(deployment);
  if (d.phase === "live") return <Badge tone="ok">{d.devnet ? "local dev chain, verified" : "testnet deployment verified"}</Badge>;
  if (d.phase === "unavailable") return <Badge tone="warn">deployment unavailable</Badge>;
  if (d.phase === "failed") return <Badge tone="err">verification failed</Badge>;
  return <Badge pending tone="info">connecting</Badge>;
}

/** Deployment status, RPC health, and the custom RPC setting. */
export function NetworkPanel() {
  const d = useStore(deployment);
  const tip = useStore(chainTip);
  const [rpc, setRpc] = useState(customRpc);
  const [rpcError, setRpcError] = useState<string | null>(null);
  const action = useAction();

  const apply = (value: string) => {
    const problem = value.trim() ? checkRpcUrl(value) : null;
    setRpcError(problem);
    if (problem) return;
    setCustomRpc(value);
    void action.run("Connecting", connect);
  };

  return (
    <section className="card" aria-labelledby="net-title" data-testid="network-panel">
      <div className="card-head">
        <h3 id="net-title">Deployment and network</h3>
        <DeploymentBadge />
      </div>

      {d.phase === "loading" || d.phase === "connecting" ? <Spinner label="Verifying the deployment against the node" /> : null}

      {d.phase === "unavailable" && (
        <Callout tone="warn" title="Read-only mode: no live account features">
          {d.reason} Nothing on this site is simulated to look live. Education, the inventory, benchmarks on your
          device and local vault and key generation still work.
        </Callout>
      )}
      {d.phase === "failed" && (
        <Callout tone="err" title="Live features are disabled (failed closed)">
          <span className="mono">{d.reason}</span>
        </Callout>
      )}
      {d.phase === "live" && (
        <KV
          cols={2}
          items={[
            ["Network", d.devnet ? "Local dev chain (development only)" : "CKB testnet"],
            ["RPC endpoint", <span className="mono" key="u">{d.rpcUrl}</span>],
            ["Genesis hash", <span className="stack-sm" key="g"><Hash value={`0x${d.evidence.genesisHash}`} label="genesis hash" /><Provenance kind="verified" /></span>],
            ["Tip block", <span className="row" key="t"><span data-testid="tip">{tip === null ? "unknown" : tip.toString()}</span><Provenance kind="observed" /></span>],
            ["Kernel code", <span className="stack-sm" key="k"><Hash value={`0x${d.manifest.kernel.dataHash}`} label="kernel data hash" /><Provenance kind="verified" /></span>],
            ["Verifier binaries", `${d.manifest.verifiers.length} listed, all bytes hashed locally (BLAKE2b-256 and SHA-512)`],
          ]}
        />
      )}

      {d.phase !== "loading" && d.phase !== "connecting" && (
        <details>
          <summary>RPC endpoints</summary>
          <div className="stack">
            <p className="small muted">
              Candidates come from the deployment manifest. Each is health-checked; the first one whose chain and
              code cells match the manifest is used. Your requests go directly from this browser to the endpoint.
            </p>
            {d.probes.length > 0 && (
              <ul className="stack-sm">
                {d.probes.map((p) => (
                  <li key={p.url} className="row small">
                    <Badge tone={p.ok ? "ok" : "err"}>{p.ok ? "reachable" : "failed"}</Badge>
                    <span className="mono">{p.url}</span>
                    <span className="faint">{p.ok ? `tip ${p.tip?.toString()} in ${p.ms} ms` : p.error}</span>
                  </li>
                ))}
              </ul>
            )}
            {d.phase === "unavailable" && (
              <div>
                <button type="button" className="btn ghost sm" onClick={() => void action.run("Checking endpoints", probeCandidates)}>
                  Check RPC health
                </button>
              </div>
            )}
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                apply(rpc);
              }}
            >
              <Field
                label="Custom RPC endpoint (HTTPS)"
                type="url"
                value={rpc}
                onChange={setRpc}
                error={rpcError}
                mono
                placeholder="https://"
                help="Tried first. It must serve the same chain and code as the manifest or it is refused."
              />
              <div className="row">
                <button type="submit" className="btn ghost sm">Use this endpoint</button>
                {customRpc() && (
                  <button type="button" className="btn link" onClick={() => { setRpc(""); apply(""); }}>
                    Remove custom endpoint
                  </button>
                )}
              </div>
            </form>
            {action.busy && <Spinner label={action.busy} />}
          </div>
        </details>
      )}
    </section>
  );
}
