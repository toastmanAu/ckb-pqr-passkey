import { ALGORITHM_SETS, familyName } from "@ckb-quantum-account/sdk";
import { Callout, Hash, Provenance } from "../components/ui";
import { deployment } from "../lib/network";
import { useStore } from "../lib/store";
import { useAsync } from "../components/ui";
import { core } from "../lib/core";

const LIBRARIES = [
  { name: "ml-dsa (RustCrypto)", version: "0.1.2", use: "ML-DSA signing and verification (FIPS 204), wallet core and on-chain verifiers", status: "release" },
  { name: "slh-dsa (RustCrypto)", version: "0.2.0-rc.5", use: "SLH-DSA signing and verification (FIPS 205), wallet core and on-chain verifiers", status: "release candidate" },
  { name: "hash-wasm", version: "4.13.0", use: "Argon2id for the vault password (browser only)", status: "release" },
  { name: "WebCrypto (browser)", version: "platform", use: "AES-256-GCM vault encryption, SHA-512, random numbers", status: "platform" },
  { name: "@ckb-ccc/core", version: "1.24.0", use: "CKB RPC, transaction types, secp256k1 fee wallet", status: "release" },
];

export function Inventory() {
  const d = useStore(deployment);
  const version = useAsync(() => core.call<{ protocol: string; stateVersion: number; abiVersion: number }>("version"), []);
  return (
    <>
      <div className="page-head">
        <span className="eyebrow">Cryptographic inventory</span>
        <h1>What this account is made of</h1>
        <p className="lead">Algorithms, parameter sets, code hashes and libraries, and what none of it protects against.</p>
      </div>

      <section className="card" aria-labelledby="inv-alg">
        <h3 id="inv-alg">Signature algorithms and parameter sets</h3>
        <p className="muted small">
          Sizes are the standardized values. The category is what the standard claims for the parameter set alone,
          not a property of the whole account. Whether a set can be used depends on a verifier for it being deployed.
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Parameter set</th><th scope="col">Standard</th><th scope="col">Family</th>
                <th scope="col" className="num">Public key</th><th scope="col" className="num">Signature</th>
                <th scope="col" className="num">Category</th><th scope="col">Verifier deployed</th>
              </tr>
            </thead>
            <tbody>
              {ALGORITHM_SETS.map((a) => {
                const deployed = d.phase === "live" && d.manifest.verifiers.some((v) => v.algorithm === a.algorithm && (a.suite === undefined || v.suite === a.suite));
                const isDefault = a.name === "ML-DSA-65" || a.name === "SLH-DSA-SHA2-192s";
                return (
                  <tr key={a.name}>
                    <th scope="row">{a.name}{isDefault && <span className="faint"> (default)</span>}</th>
                    <td>{a.standard}</td>
                    <td>{familyName(a.family)}</td>
                    <td className="num">{a.publicKeyBytes} B</td>
                    <td className="num">{a.signatureBytes.toLocaleString("en-US")} B</td>
                    <td className="num">{a.category}</td>
                    <td>{d.phase === "live" ? (deployed ? "yes" : "no") : "unknown (no verified deployment)"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="muted small">
          Both are used in pure mode with an empty context over a 64-byte transcript digest. P-256 / WebAuthn is defined
          by the protocol for the educational migration path but <strong>is not available in this build</strong>: no
          P-256 verifier exists yet.
        </p>
      </section>

      <section className="card" aria-labelledby="inv-hash">
        <h3 id="inv-hash">Hash functions and fixed parts</h3>
        <dl className="kv cols">
          <div><dt>H256</dt><dd>BLAKE2b-256 with personalization <code className="mono">ckb-default-hash</code>: account id, script and code data hashes, transaction hashes</dd></div>
          <div><dt>H512</dt><dd>SHA-512: authorization, creation and enrollment transcripts, ML-DSA key commitments, verifier code pinning, recovery commitments</dd></div>
          <div><dt>Protocol core in this page</dt><dd>{version.data ? `v${version.data.protocol}, state version ${version.data.stateVersion}, verifier ABI ${version.data.abiVersion} (Rust compiled to WebAssembly, single thread, in a Web Worker)` : version.error ? `failed to load: ${version.error}` : "loading"}</dd></div>
          <div><dt>Vault</dt><dd>Argon2id (calibrated on this device, never below 19 MiB / 2 passes) then AES-256-GCM with a fresh 96-bit nonce per write; header authenticated</dd></div>
        </dl>
        <p className="muted small">
          These are shared by both signature families. A break of SHA-512, of CKB's BLAKE2b identities, of the kernel
          or of the CKB VM is not covered by having two signature algorithms.
        </p>
      </section>

      <section className="card" aria-labelledby="inv-code">
        <div className="card-head">
          <h3 id="inv-code">Deployed code</h3>
          {d.phase === "live" && <Provenance kind="verified" />}
        </div>
        {d.phase === "live" ? (
          <>
            <p className="muted small">
              Read from the connected node and hashed in this browser with both functions; all match the deployment
              manifest. An account pins its verifiers by these two hashes, so the code behind a slot cannot change
              without a transaction the account authorizes.
            </p>
            <div className="table-wrap">
              <table>
                <thead><tr><th scope="col">Binary</th><th scope="col" className="num">Size</th><th scope="col">CKB data hash</th><th scope="col">SHA-512</th></tr></thead>
                <tbody>
                  {d.evidence.cells.map((c) => (
                    <tr key={c.name}>
                      <th scope="row">{c.name}</th>
                      <td className="num">{c.size.toLocaleString("en-US")} B</td>
                      <td><Hash value={`0x${c.dataHash}`} label={`${c.name} data hash`} /></td>
                      <td><Hash value={c.sha512} label={`${c.name} SHA-512`} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="small muted">Source commit in manifest: {d.manifest.sourceCommit ?? "not recorded"}</p>
          </>
        ) : (
          <Callout tone="warn" title="No verified deployment">
            Kernel and verifier hashes are shown only after the deployment manifest has been verified against a node.
            None are listed now, and none are invented.
          </Callout>
        )}
      </section>

      <section className="card" aria-labelledby="inv-lib">
        <h3 id="inv-lib">Libraries</h3>
        <div className="table-wrap">
          <table>
            <thead><tr><th scope="col">Library</th><th scope="col">Version</th><th scope="col">Used for</th><th scope="col">Status</th></tr></thead>
            <tbody>
              {LIBRARIES.map((l) => (
                <tr key={l.name}><th scope="row">{l.name}</th><td className="mono">{l.version}</td><td>{l.use}</td><td>{l.status}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card warn" aria-labelledby="inv-risk">
        <h3 id="inv-risk">Unresolved risks</h3>
        <ul className="stack small">
          <li><strong>Unaudited reference code.</strong> Kernel, verifier adapters, wallet core and this page have had no independent security review. No FIPS validation is claimed for anything.</li>
          <li><strong>Release-candidate library.</strong> SLH-DSA comes from slh-dsa 0.2.0-rc.5; its API and behaviour may still change before a stable release.</li>
          <li><strong>Testnet only.</strong> There is no mainnet option. Testnet coins have no value and the testnet can be reset.</li>
          <li><strong>Two families are not a proof of independence.</strong> Family labels are assertions. Protection against the failure of one family assumes independent keys, correct implementations and intact shared parts.</li>
          <li><strong>The browser is the weak point.</strong> A hosted page can be replaced by whoever controls the host; a malicious extension or compromised device can read both keys while the vault is unlocked. HTTPS does not authenticate this page with post-quantum cryptography. Hardware signing is future work.</li>
          <li><strong>The fee wallet is classical.</strong> It is a secp256k1 key. It cannot move account funds or change the account, but its own balance has no post-quantum protection.</li>
          <li><strong>State capacity is locked.</strong> Version 1 has no close operation.</li>
        </ul>
      </section>
    </>
  );
}
