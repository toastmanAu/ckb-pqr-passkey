import { useEffect, type ReactNode } from "react";
import { TxApproval } from "./components/TxApproval";
import { chainTip, connect, deployment } from "./lib/network";
import { useStore } from "./lib/store";
import { href, useRoute, type Route } from "./router";
import { AccountPublic } from "./routes/AccountPublic";
import { Benchmarks } from "./routes/Benchmarks";
import { Home } from "./routes/Home";
import { Inspect } from "./routes/Inspect";
import { Inventory } from "./routes/Inventory";
import { Lab } from "./routes/Lab";
import { Migration } from "./routes/Migration";
import { Wallet } from "./routes/Wallet";
import { initVault } from "./vault/session";

const NAV: { route: Route; label: string }[] = [
  { route: { name: "wallet" }, label: "Wallet" },
  { route: { name: "account", accountId: "" }, label: "Account" },
  { route: { name: "inspect", txHash: "" }, label: "Inspect" },
  { route: { name: "migration" }, label: "Migration" },
  { route: { name: "lab" }, label: "Lab" },
  { route: { name: "benchmarks" }, label: "Benchmarks" },
  { route: { name: "inventory" }, label: "Inventory" },
];

const TITLES: Record<Route["name"], string> = {
  home: "CKB Quantum Account", wallet: "Wallet", account: "Account", inspect: "Inspect transaction",
  migration: "Migration lab", lab: "Security lab", benchmarks: "Benchmarks", inventory: "Cryptographic inventory",
  "not-found": "Not found",
};

function page(route: Route): ReactNode {
  switch (route.name) {
    case "home": return <Home />;
    case "wallet": return <Wallet />;
    case "account": return <AccountPublic accountId={route.accountId} />;
    case "inspect": return <Inspect txHash={route.txHash} />;
    case "migration": return <Migration />;
    case "lab": return <Lab />;
    case "benchmarks": return <Benchmarks />;
    case "inventory": return <Inventory />;
    case "not-found":
      return (
        <div className="page-head">
          <h1>Nothing at this address</h1>
          <p className="lead">The link is not a route of this application. <a href="#/">Go to the start page.</a></p>
        </div>
      );
  }
}

function Footer() {
  const d = useStore(deployment);
  const tip = useStore(chainTip);
  const manifest = "manifestJson" in d ? d.manifestJson : null;
  const network = d.phase === "live" ? (d.devnet ? "local dev chain" : "CKB testnet") : manifest?.network === "ckb-testnet" ? "CKB testnet (not connected)" : "not connected";
  return (
    <footer className="foot">
      <div className="foot-in" data-testid="footer">
        <span>Build <b data-testid="build-id">{__BUILD_ID__}</b></span>
        <span>Manifest <b data-testid="manifest-status">{manifest?.status ?? "none"}</b></span>
        <span>Network <b data-testid="network-name">{network}</b></span>
        {tip !== null && <span>Tip <b>{tip.toString()}</b></span>}
        <span>Testnet reference. Unaudited. No mainnet. No backend, analytics or external scripts.</span>
      </div>
    </footer>
  );
}

export function App() {
  const route = useRoute();
  const d = useStore(deployment);

  useEffect(() => {
    void connect();
    void initVault();
  }, []);

  useEffect(() => {
    document.title = `${TITLES[route.name]} · CKB Quantum Account (testnet)`;
    window.scrollTo(0, 0);
    document.getElementById("main")?.focus({ preventScroll: true });
  }, [route.name]);

  return (
    <>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById("main")?.focus(); }}>Skip to content</a>
      {__QA_DEVNET__ && d.phase === "live" && d.devnet && (
        <div className="banner" role="status" data-testid="devnet-banner">LOCAL DEV CHAIN — development build, throwaway chain, not testnet</div>
      )}
      <header className="topbar">
        <div className="topbar-in">
          <a className="brand" href="#/" aria-label="CKB Quantum Account, start page">
            <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
              <path d="M10 1 2 5v5c0 4.4 3.2 7.9 8 9 4.8-1.1 8-4.6 8-9V5z" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
              <path d="m6.5 10 2.5 2.5 4.5-5" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span>Quantum Account</span>
            <small>testnet</small>
          </a>
          <nav className="nav" aria-label="Sections">
            {NAV.map((n) => (
              <a key={n.label} href={href(n.route)} aria-current={route.name === n.route.name ? "page" : undefined}>{n.label}</a>
            ))}
          </nav>
        </div>
      </header>
      <main id="main" tabIndex={-1}>{page(route)}</main>
      <Footer />
      <TxApproval />
    </>
  );
}
