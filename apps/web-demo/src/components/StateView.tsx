import {
  algorithmName, capabilityOps, familyIsPq, familyName, operationName, suiteOf,
  type Manifest, type ParsedState,
} from "@ckb-quantum-account/sdk";
import { Badge, Hash } from "./ui";

/** Authenticator slots and policies of a parsed state. Every value comes from the state bytes. */
export function StateView({ state, manifest }: { state: ParsedState; manifest: Manifest }) {
  return (
    <div className="stack">
      <h4>Authenticator slots</h4>
      <ul className="stack">
        {state.entries.map((e) => {
          const verifier = manifest.verifiers.find((v) => v.dataHash === e.codeDataHash && v.sha512 === e.codeSha512);
          return (
            <li key={e.slot} className="card flat tight" data-testid={`slot-${e.slot}`}>
              <div className="card-head">
                <h4>
                  Slot {e.slot}: {algorithmName(e.algorithm, suiteOf(e))}
                </h4>
                <span className="row">
                  <Badge tone={familyIsPq(e.family) ? "info" : "warn"}>{familyName(e.family)}</Badge>
                  {verifier ? <Badge tone="ok">verifier in manifest</Badge> : <Badge tone="err">verifier not in manifest</Badge>}
                </span>
              </div>
              <dl className="kv cols">
                <div>
                  <dt>May authorize</dt>
                  <dd className="small">{capabilityOps(e.capabilities).map(operationName).join(", ")}</dd>
                </div>
                <div>
                  <dt>Weight</dt>
                  <dd>{e.weight}</dd>
                </div>
                <div>
                  <dt>{e.keyMode === 2 ? "Public key commitment (SHA-512)" : "Public key"}</dt>
                  <dd><Hash value={e.keyMaterial} label={`slot ${e.slot} key material`} /></dd>
                </div>
                <div>
                  <dt>Verifier code (CKB data hash)</dt>
                  <dd><Hash value={e.codeDataHash} label={`slot ${e.slot} verifier data hash`} /></dd>
                </div>
                <div>
                  <dt>Verifier code (SHA-512)</dt>
                  <dd><Hash value={e.codeSha512} label={`slot ${e.slot} verifier SHA-512`} /></dd>
                </div>
              </dl>
            </li>
          );
        })}
      </ul>
      <h4>Policies</h4>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">Operation</th>
              <th scope="col" className="num">Min weight</th>
              <th scope="col" className="num">Min PQ families</th>
              <th scope="col">Required families</th>
            </tr>
          </thead>
          <tbody>
            {state.policies.map((p) => (
              <tr key={p.op}>
                <td>{operationName(p.op)}</td>
                <td className="num">{p.minTotalWeight}</td>
                <td className="num">{p.minDistinctPq}</td>
                <td>{p.requirements.map(([f, w]) => `${familyName(f)} ≥ ${w}`).join(" AND ") || "none"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
