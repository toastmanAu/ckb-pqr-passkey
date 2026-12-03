import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";

const root = resolve(import.meta.dirname, "../..");
const pkg = JSON.parse(readFileSync(resolve(import.meta.dirname, "package.json"), "utf8")) as { version: string };

/** Reproducible build id: version + commit (+dirty). No timestamps. */
function buildId(): string {
  if (process.env.QA_BUILD_ID) return process.env.QA_BUILD_ID;
  try {
    const sha = execSync("git rev-parse --short=10 HEAD", { cwd: root, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    const dirty = execSync("git status --porcelain", { cwd: root, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    return `${pkg.version}+${sha}${dirty ? ".dirty" : ""}`;
  } catch {
    return `${pkg.version}+nogit`;
  }
}

/**
 * The deployment manifest is copied into the app at build time: inlined for the code
 * (so a missing file cannot be mistaken for "live") and emitted next to it for readers.
 */
function deployManifest(): Plugin {
  const file = resolve(root, "deploy/testnet.json");
  return {
    name: "qa-deploy-manifest",
    config: () => ({ define: { __QA_MANIFEST__: readFileSync(file, "utf8") } }),
    generateBundle() {
      this.emitFile({ type: "asset", fileName: "deploy/testnet.json", source: readFileSync(file) });
    },
  };
}

/** Content-Security-Policy as a meta tag (GitHub Pages cannot send the header). */
function csp(devnet: boolean): Plugin {
  const connect = devnet ? "connect-src 'self' https: http://127.0.0.1:* http://localhost:*" : "connect-src 'self' https:";
  const policy = [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "worker-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    connect,
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
  return {
    name: "qa-csp",
    apply: "build",
    transformIndexHtml: (html) =>
      html.replace("<!--csp-->", `<meta http-equiv="Content-Security-Policy" content="${policy}" />`),
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, import.meta.dirname, "VITE_");
  const devnet = mode === "development" || env.VITE_QA_ALLOW_DEVNET === "1";
  return {
    base: "./",
    plugins: [react(), deployManifest(), csp(devnet)],
    define: {
      __BUILD_ID__: JSON.stringify(buildId()),
      // Constant-folded: with `false` every devnet branch is removed from the bundle.
      __QA_DEVNET__: JSON.stringify(devnet),
    },
    worker: { format: "es" },
    server: { fs: { allow: [root] } },
    build: { target: "es2022", sourcemap: false, chunkSizeWarningLimit: 1200 },
  };
});
