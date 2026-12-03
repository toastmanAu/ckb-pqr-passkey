// Fails the production build if anything from the local-dev-chain path, or anything
// that looks like key material, reached dist/. Run by `pnpm build`.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const dist = join(import.meta.dirname, "..", process.argv[2] ?? "dist");

// "ckb-devnet" alone is allowed: it is a network-name literal inside the SDK's manifest
// parser, which the app refuses unless the build is a devnet build.
const FORBIDDEN = [
  // The SDK's transaction builders name the fee payer `funder`; that property name is
  // allowed. What must not ship is the dev-chain funder key path or its loader.
  [/funder[._-]?key|dev chain funder|not a dev chain manifest/i, "dev chain funder key path"],
  [/\b(0x)?[0-9a-f]{64}\b(?=["'`]\s*[,)]\s*["'`]?passthrough)/i, "inline private key"],
  [/VITE_QA_DEVNET/, "devnet environment variable name"],
  [/LOCAL DEV CHAIN/, "devnet banner"],
  [/dev-faucet/, "dev faucet control"],
  [/127\.0\.0\.1|\/\/localhost/, "loopback address"],
  [/secp256k1_dep_group_tx/, "devnet manifest field"],
  [/sourceMappingURL/, "source map reference"],
  [/https?:\/\/[^"'\s)]*(googletagmanager|google-analytics|sentry|segment|plausible|unpkg|jsdelivr|cdnjs)/i, "analytics or CDN URL"],
];

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

const problems = [];
let total = 0;
for (const file of files(dist)) {
  const bytes = readFileSync(file);
  total += bytes.length;
  if (file.endsWith(".wasm")) continue;
  const text = bytes.toString("utf8");
  for (const [pattern, what] of FORBIDDEN) {
    const m = pattern.exec(text);
    if (m) problems.push(`${relative(dist, file)}: ${what} (${JSON.stringify(text.slice(Math.max(0, m.index - 30), m.index + 40))})`);
  }
}

const html = readFileSync(join(dist, "index.html"), "utf8");
if (!html.includes("Content-Security-Policy")) problems.push("index.html: no Content-Security-Policy");
if (/(src|href)="https?:/.test(html)) problems.push("index.html: loads an absolute URL");
if (/(src|href)="\//.test(html)) problems.push("index.html: root-absolute asset path (breaks a GitHub Pages subpath)");

if (problems.length) {
  process.stderr.write(`dist check FAILED:\n  ${problems.join("\n  ")}\n`);
  process.exit(1);
}
process.stdout.write(`dist check passed: ${files(dist).length} files, ${(total / 1024).toFixed(0)} KiB, no devnet path, key reference, loopback address, source map, analytics or CDN.\n`);
