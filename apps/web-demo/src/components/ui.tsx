import { useEffect, useId, useState, type ReactNode } from "react";
import qrcode from "qrcode-generator";
import { errorText, shortHex } from "../lib/format";

type Tone = "ok" | "warn" | "err" | "info" | "plain";

export function Badge({ tone, pending, children }: { tone?: Tone; pending?: boolean; children: ReactNode }) {
  return <span className={`badge ${tone ?? ""} ${pending ? "pending" : ""}`}>{children}</span>;
}

export function Callout({ tone, title, children, role }: { tone?: Tone; title?: string; children?: ReactNode; role?: "alert" | "status" }) {
  return (
    <div className={`callout ${tone ?? ""}`} role={role ?? (tone === "err" ? "alert" : undefined)}>
      {title && <strong>{title}</strong>}
      {children && <div>{children}</div>}
    </div>
  );
}

export function Spinner({ label }: { label: string }) {
  return (
    <span className="row" role="status">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

/** Where a displayed value comes from. The distinction is part of the product. */
export function Provenance({ kind }: { kind: "verified" | "observed" | "local" }) {
  if (kind === "verified") return <Badge tone="ok">independently verified</Badge>;
  if (kind === "local") return <Badge tone="info">local check</Badge>;
  return <Badge tone="plain">RPC-observed</Badge>;
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(t);
  }, [copied]);
  return (
    <button
      type="button"
      className="copy"
      aria-label={`Copy ${label}`}
      onClick={() => void navigator.clipboard?.writeText(value).then(() => setCopied(true), () => undefined)}
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

export function Hash({ value, label, full, href }: { value: string; label: string; full?: boolean; href?: string }) {
  const text = full ? value : shortHex(value, 10, 8);
  return (
    <span className="hash">
      {href ? <a href={href}><code title={value}>{text}</code></a> : <code title={value}>{text}</code>}
      <CopyButton value={value} label={label} />
    </span>
  );
}

export function KV({ items, cols }: { items: [string, ReactNode][]; cols?: 2 | 3 }) {
  return (
    <dl className={`kv ${cols === 3 ? "cols3" : cols === 2 ? "cols" : ""}`}>
      {items.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

interface FieldProps {
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: "text" | "password" | "url";
  help?: ReactNode;
  error?: string | null;
  mono?: boolean;
  autoComplete?: string;
  placeholder?: string;
  inputMode?: "decimal" | "text" | "url";
  name?: string;
}

export function Field(p: FieldProps) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{p.label}</label>
      <input
        id={id}
        name={p.name}
        type={p.type ?? "text"}
        value={p.value}
        className={p.mono ? "mono-in" : undefined}
        autoComplete={p.autoComplete ?? "off"}
        autoCapitalize="none"
        autoCorrect="off"
        spellCheck={false}
        inputMode={p.inputMode}
        placeholder={p.placeholder}
        aria-invalid={p.error ? true : undefined}
        aria-describedby={p.error ? `${id}-e` : p.help ? `${id}-h` : undefined}
        onChange={(e) => p.onChange(e.target.value)}
      />
      {p.error ? <span className="error" id={`${id}-e`}>{p.error}</span> : p.help ? <span className="help" id={`${id}-h`}>{p.help}</span> : null}
    </div>
  );
}

/** QR code as plain SVG paths (no images, no inline styles). */
export function Qr({ value, label }: { value: string; label: string }) {
  const qr = qrcode(0, "M");
  qr.addData(value);
  qr.make();
  const n = qr.getModuleCount();
  let d = "";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
  return (
    <figure className="qr">
      <svg viewBox={`-2 -2 ${n + 4} ${n + 4}`} role="img" aria-label={label} shapeRendering="crispEdges">
        <path d={d} fill="#000" />
      </svg>
    </figure>
  );
}

/** Run an async action with busy and error state. */
export function useAction(): {
  busy: string | null;
  error: string | null;
  run: (label: string, fn: () => Promise<void>) => Promise<void>;
  clear: () => void;
} {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  return {
    busy,
    error,
    clear: () => setError(null),
    async run(label, fn) {
      if (busy) return;
      setBusy(label);
      setError(null);
      try {
        await fn();
      } catch (e) {
        setError(errorText(e));
      } finally {
        setBusy(null);
      }
    },
  };
}

export function ActionStatus({ action }: { action: { busy: string | null; error: string | null } }) {
  if (action.busy) return <Spinner label={action.busy} />;
  if (action.error) return <Callout tone="err" title="That did not work">{action.error}</Callout>;
  return null;
}

/** Load async data keyed by `deps`; `reload()` refetches. Unknown stays unknown. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[]): { data: T | undefined; error: string | null; loading: boolean; reload: () => void } {
  const [state, setState] = useState<{ data: T | undefined; error: string | null; loading: boolean }>({ data: undefined, error: null, loading: true });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true }));
    fn().then(
      (data) => live && setState({ data, error: null, loading: false }),
      (e) => live && setState({ data: undefined, error: errorText(e), loading: false }),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { ...state, reload: () => setTick((t) => t + 1) };
}

export function downloadText(filename: string, text: string, type = "application/json"): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
