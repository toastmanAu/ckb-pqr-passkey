import { useState } from "react";
import { NetworkPanel } from "../components/NetworkPanel";
import { Callout } from "../components/ui";
import benchmarks from "../data/benchmarks.json";
import { deployment } from "../lib/network";
import { useStore } from "../lib/store";
import { href, navigate, parseRoute } from "../router";

const { stateBytes, cellOverheadBytes, occupiedCkb } = benchmarks.stateCell;

function Lookup() {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const go = (kind: "account" | "inspect") => {
    const route = parseRoute(`#/${kind}/${text.trim()}`);
    if (route.name === "not-found") return setError("Enter 32 bytes of hex (64 characters), with or without 0x.");
    setError(null);
    navigate(route);
  };
  return (
    <section className="card" aria-labelledby="lookup-title">
      <h3 id="lookup-title">Look up without a wallet</h3>
      <p className="muted small">Public, read-only views. They work from a shared link and never need a vault or a key.</p>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); go("account"); }}>
        <div className="field">
          <label htmlFor="lookup">Account ID or transaction hash</label>
          <input id="lookup" className="mono-in" value={text} onChange={(e) => setText(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={error ? true : undefined} />
          {error && <span className="error">{error}</span>}
        </div>
        <div className="row">
          <button type="submit" className="btn ghost">View account</button>
          <button type="button" className="btn ghost" onClick={() => go("inspect")}>Inspect transaction</button>
        </div>
      </form>
    </section>
  );
}

export function Home() {
  const d = useStore(deployment);
  const live = d.phase === "live";
  return (
    <>
      <section className="hero" aria-labelledby="hero-title">
        <span className="eyebrow">Nervos CKB · testnet reference · unaudited</span>
        <h1 id="hero-title">An account that needs <em>two post-quantum signatures</em>, and can change them.</h1>
        <p className="lead">
          Every spend is authorized by ML-DSA-65 (lattice) <strong>and</strong> SLH-DSA-SHA2-192s (hash-based). Keys,
          parameters and verifier code can be replaced later without moving funds, and never below the security
          floor the account started with.
        </p>
        <div className="row">
          <a
            className="btn primary lg"
            href={href({ name: "wallet" })}
            aria-disabled={live ? undefined : true}
            data-testid="create-cta"
            onClick={(e) => { if (!live) e.preventDefault(); }}
          >
            Create dual-PQ account
          </a>
          <a className="btn ghost lg" href={href({ name: "inventory" })}>What is inside</a>
        </div>
        {!live && d.phase !== "loading" && d.phase !== "connecting" && (
          <p className="small muted" data-testid="create-unavailable">
            Account creation is unavailable: {d.phase === "unavailable" ? "the protocol is not deployed to the testnet yet." : "the deployment could not be verified."}{" "}
            You can still <a href={href({ name: "wallet" })}>create a local vault</a>, run the <a href={href({ name: "benchmarks" })}>benchmarks</a> and explore the <a href={href({ name: "lab" })}>rule lab</a>.
          </p>
        )}
      </section>

      <NetworkPanel />

      <section className="grid-2" aria-label="Before you create an account">
        <div className="card">
          <h3>What creating an account locks</h3>
          <p className="stat">{occupiedCkb} CKB <small>in the state cell</small></p>
          <svg viewBox="0 0 695 12" preserveAspectRatio="none" width="100%" height="12" role="img" aria-label={`${stateBytes} bytes of state and ${cellOverheadBytes} bytes of cell overhead`}>
            <rect x="0" y="0" width={stateBytes} height="12" fill="hsl(187 86% 53%)" />
            <rect x={stateBytes} y="0" width={cellOverheadBytes} height="12" fill="hsl(187 50% 34%)" />
          </svg>
          <p className="legend">
            <span><i className="a" />{stateBytes} bytes of account state</span>
            <span><i className="b" />{cellOverheadBytes} bytes of cell overhead</span>
          </p>
          <p className="muted small">
            On CKB one byte of on-chain storage occupies one CKB. The default state is {stateBytes} bytes (two keys,
            four policies, the floor) plus {cellOverheadBytes} bytes for the cell itself. This capacity stays in the
            state cell: version 1 of the protocol cannot withdraw it or close the account. Adding recovery keys
            makes the state, and the locked amount, larger.
          </p>
        </div>
        <div className="card">
          <h3>Fees come from a separate wallet</h3>
          <p className="muted small">
            Creating the account and every key or policy change is paid by a separate fee wallet, an ordinary
            secp256k1 key kept in the same encrypted vault. The account itself only pays for its own transfers.
            That fee wallet is <strong>not</strong> post-quantum; it can never authorize anything on the account.
          </p>
          <p className="muted small">
            You fund the fee wallet with testnet CKB from the{" "}
            <a href="https://faucet.nervos.org" target="_blank" rel="noreferrer noopener">Nervos faucet</a>. This site
            does not contact the faucet and cannot tell you how much it will give you or how often; you need a bit
            more than {occupiedCkb} CKB for the state cell plus fees and change.
          </p>
          <p className="muted small">Keys are generated in this browser. You are asked to export an encrypted backup before any funds move.</p>
        </div>
      </section>

      <Lookup />

      <Callout tone="warn" title="Know what this is">
        Testnet only, reference code, not audited; one cryptographic library is a release candidate. A hosted web
        page can be changed by whoever controls the host, and a compromised browser can read both keys. Never use it
        for real funds. See the <a href={href({ name: "inventory" })}>inventory and risk notes</a>.
      </Callout>
    </>
  );
}
