import { useState } from "react";
import { MLDSA_SETS, SLH_SETS, type AlgorithmInfo } from "@ckb-quantum-account/sdk";
import { Callout, KV, Spinner, useAction } from "../components/ui";
import benchmarks from "../data/benchmarks.json";
import { core } from "../lib/core";
import { formatBytes, formatCycles, formatMs } from "../lib/format";
import { timeSet, type DeviceTiming } from "../lib/local-fixtures";

const pick = (names: string[]): AlgorithmInfo[] => names.map((n) => [...MLDSA_SETS, ...SLH_SETS].find((s) => s.name === n)!);
const DEFAULT = pick(["ML-DSA-65", "SLH-DSA-SHA2-192s"]);
const EXTENDED = pick(["ML-DSA-44", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-256s"]);

function deviceInfo(): [string, string][] {
  const nav = navigator as Navigator & { deviceMemory?: number; userAgentData?: { platform?: string; mobile?: boolean } };
  return [
    ["User agent", nav.userAgent],
    ["Platform", nav.userAgentData?.platform ?? nav.platform ?? "not reported"],
    ["Logical cores", nav.hardwareConcurrency ? String(nav.hardwareConcurrency) : "not reported"],
    ["Device memory", nav.deviceMemory ? `${nav.deviceMemory} GB (browser-rounded)` : "not reported by this browser"],
    ["Cross-origin isolated", `${String(self.crossOriginIsolated)} (not required; the core is single-threaded)`],
    ["Build", __BUILD_ID__],
  ];
}

export function Benchmarks() {
  const [rows, setRows] = useState<DeviceTiming[]>([]);
  const action = useAction();
  const run = (sets: AlgorithmInfo[]) =>
    action.run("Measuring on this device", async () => {
      for (const s of sets) {
        const t = await timeSet(core, s);
        setRows((r) => [...r.filter((x) => x.name !== t.name), t]);
      }
    });

  return (
    <>
      <div className="page-head">
        <span className="eyebrow">Benchmarks</span>
        <h1>Measured, not estimated</h1>
        <p className="lead">On-chain cost from a real node, and signing speed measured right now on your device.</p>
      </div>

      <section className="card" aria-labelledby="bench-device">
        <h3 id="bench-device">This device</h3>
        <p className="muted small">
          Runs in the same WebAssembly core the wallet signs with: one key generation, one real signature over a
          locally built transcript, and one verification of that signature. One run each; expect variation.
          Nothing is sent anywhere.
        </p>
        <div className="row">
          <button type="button" className="btn primary" disabled={!!action.busy} onClick={() => void run(DEFAULT)} data-testid="bench-run">Measure the default profile</button>
          <button type="button" className="btn ghost" disabled={!!action.busy} onClick={() => void run(EXTENDED)}>Measure other parameter sets (slower)</button>
        </div>
        {action.busy && <Spinner label={`${action.busy} (SLH-DSA signing takes seconds)`} />}
        {action.error && <Callout tone="err" title="Benchmark failed">{action.error}</Callout>}
        {rows.length > 0 ? (
          <div className="table-wrap">
            <table data-testid="bench-results">
              <thead>
                <tr><th scope="col">Parameter set</th><th scope="col" className="num">Key generation</th><th scope="col" className="num">Sign</th><th scope="col" className="num">Verify</th><th scope="col" className="num">Proof size</th><th scope="col">Signature checked</th></tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.name}>
                    <th scope="row">{r.name}</th>
                    <td className="num">{formatMs(r.keygenMs)}</td>
                    <td className="num">{formatMs(r.signMs)}</td>
                    <td className="num">{formatMs(r.verifyMs)}</td>
                    <td className="num">{r.proofBytes.toLocaleString("en-US")} B</td>
                    <td>{r.verified ? "valid" : "INVALID (report this)"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="faint small">No measurements yet on this device.</p>
        )}
        <KV cols={2} items={deviceInfo().map(([k, v]) => [k, <span className="small" key={k}>{v}</span>])} />
      </section>

      <section className="card" aria-labelledby="bench-chain">
        <div className="card-head">
          <h3 id="bench-chain">On-chain cost of the default profile</h3>
          <span className="badge plain">{benchmarks.source}</span>
        </div>
        <p className="muted small">{benchmarks.note}</p>
        <div className="table-wrap">
          <table>
            <thead><tr><th scope="col">Operation</th><th scope="col" className="num">Proofs</th><th scope="col" className="num">Size</th><th scope="col" className="num">VM cycles</th><th scope="col" className="num">Of the pool limit</th></tr></thead>
            <tbody>
              {benchmarks.operations.map((o) => (
                <tr key={o.name}>
                  <th scope="row">{o.name}</th>
                  <td className="num">{o.proofs}</td>
                  <td className="num">~{formatBytes(o.approxBytes)}</td>
                  <td className="num">~{formatCycles(o.approxCycles)}</td>
                  <td className="num">~{Math.round((o.approxCycles / benchmarks.poolCycleLimit) * 100)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <dl className="kv cols">
          <div><dt>Node pool limit</dt><dd>{formatCycles(benchmarks.poolCycleLimit)} cycles per transaction. An operation with more than about four post-quantum proofs does not fit, so multi-key changes are done one key per transaction.</dd></div>
          <div><dt>Fee wallet witness limit</dt><dd>{benchmarks.feeWalletWitnessLimitBytes.toLocaleString("en-US")} bytes. The secp256k1 fee lock refuses larger witnesses, so an account is created with two keys and recovery keys are added afterwards.</dd></div>
          <div><dt>State cell</dt><dd>{benchmarks.stateCell.stateBytes} bytes of state, {benchmarks.stateCell.occupiedCkb} CKB occupied.</dd></div>
          <div><dt>Network fee</dt><dd>Not listed here: it depends on the fee rate when you transact. The exact fee of every transaction is shown on its approval screen, together with the cycles the connected node measured in a dry run.</dd></div>
        </dl>
      </section>
    </>
  );
}
