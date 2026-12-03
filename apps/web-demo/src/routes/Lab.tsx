import { useState } from "react";
import { Badge, Callout, Spinner, useAction } from "../components/ui";
import { core } from "../lib/core";
import { MODEL_FAMILIES, MODEL_POLICIES, pqFamilies, verdict } from "../lib/lab-model";
import { ruleCases, runRuleCase, type RuleCase, type RuleResult } from "../lib/local-fixtures";
import { deployment } from "../lib/network";
import { useStore } from "../lib/store";

function Model() {
  const [broken, setBroken] = useState<ReadonlySet<number>>(new Set());
  const toggle = (id: number) =>
    setBroken((b) => {
      const next = new Set(b);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  return (
    <section className="card" aria-labelledby="model-title">
      <div className="card-head">
        <h3 id="model-title">If a signature family failed</h3>
        <Badge tone="warn">abstract model, not an attack</Badge>
      </div>
      <p className="muted small prose">
        Tick the families you want to assume are broken. This is plain logic over labels: a policy that requires all
        of its families is forgeable only when every one of them is broken. Nothing is attacked, no chain is
        involved, and no forgeable verifier exists in this application.
      </p>
      <fieldset className="stack-sm">
        <legend className="label">Assume broken</legend>
        {MODEL_FAMILIES.map((f) => (
          <label key={f.id} className="check">
            <input type="checkbox" checked={broken.has(f.id)} onChange={() => toggle(f.id)} />
            <span>{f.label}<br /><span className="faint">{f.note}</span></span>
          </label>
        ))}
      </fieldset>
      <div className="table-wrap">
        <table data-testid="model-table">
          <thead><tr><th scope="col">Policy</th><th scope="col" className="num">PQ families</th><th scope="col">Under these assumptions</th></tr></thead>
          <tbody>
            {MODEL_POLICIES.map((p) => {
              const v = verdict(p, broken);
              return (
                <tr key={p.id} data-testid={`model-${p.id}`}>
                  <th scope="row">{p.label}<br /><span className="faint">{p.note}</span></th>
                  <td className="num">{pqFamilies(p)}</td>
                  <td>{v === "holds" ? <Badge tone="ok">still needs an unbroken signature</Badge> : <Badge tone="err">forgeable</Badge>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="faint small prose">
        What the model leaves out: both keys stolen from one compromised device, a flaw in a verifier's code, or a
        break of the shared hash functions, kernel or VM defeat any policy here.
      </p>
    </section>
  );
}

function Rules() {
  const d = useStore(deployment);
  const [cases, setCases] = useState<RuleCase[] | null>(null);
  const [results, setResults] = useState<Record<string, RuleResult>>({});
  const action = useAction();
  const run = () =>
    action.run("Generating keys and running the checks", async () => {
      const list = await ruleCases(core, d.phase === "live" ? d.manifest : null);
      setCases(list);
      setResults({});
      for (const c of list) {
        const r = await runRuleCase(c);
        setResults((prev) => ({ ...prev, [c.id]: r }));
      }
    });
  return (
    <section className="card" aria-labelledby="rules-title">
      <div className="card-head">
        <h3 id="rules-title">Real rule rejections</h3>
        <Badge tone="info">local check by the protocol core</Badge>
      </div>
      <p className="muted small prose">
        These are real decisions, made now by the same Rust rules the on-chain kernel is built from, over a freshly
        generated dual-PQ state. They run in this page: they are <strong>not</strong> a node or VM result, and nothing
        is broadcast. A node's own verdict appears on every transaction's approval screen as its dry run.
      </p>
      <div>
        <button type="button" className="btn primary" disabled={!!action.busy} onClick={() => void run()} data-testid="rules-run">
          Try six forbidden changes
        </button>
      </div>
      {action.busy && <Spinner label={action.busy} />}
      {action.error && <Callout tone="err" title="Could not run the checks">{action.error}</Callout>}
      {cases && (
        <ul className="stack" data-testid="rules-results">
          {cases.map((c) => {
            const r = results[c.id];
            return (
              <li key={c.id} className="card flat tight" data-testid={`rule-${c.id}`}>
                <div className="card-head">
                  <h4>{c.title}</h4>
                  {!r ? <Badge pending tone="info">running</Badge> : r.refused ? <Badge tone="ok">refused</Badge> : <Badge tone="err">accepted (unexpected)</Badge>}
                </div>
                <p className="small muted">{c.attempt}</p>
                {r && (
                  <p className="small">
                    <span className="faint">{c.check} returned </span>
                    <code className="mono">{r.rule ? `${r.rule.name} (${r.rule.code})` : r.message}</code>
                    {r.rule && <span className="faint">: the exit code the kernel would return for this rule.</span>}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

export function Lab() {
  return (
    <>
      <div className="page-head">
        <span className="eyebrow">Security lab</span>
        <h1>Two different kinds of evidence</h1>
        <p className="lead">A thought experiment about family failure, clearly separate from rule checks that actually run.</p>
      </div>
      <Model />
      <Rules />
    </>
  );
}
