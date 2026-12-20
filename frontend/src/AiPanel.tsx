import { useEffect, useRef, useState } from "react";
import { currentUser, errorMessage } from "./api";
import { decide, getOrStartRun, loadAuthMode } from "./soc";
import type { AlertRun, Decision, Incident, RunStatus } from "./types";

export const STATUS: Record<RunStatus, string> = {
  awaiting_approval: "Awaiting approval", completed: "Decision recorded", failed: "Failed",
};

interface AiPanelProps {
  alert: Incident;
  onStatus: (status: RunStatus | null) => void;
  approveRequest?: number; // incrémenté par le bouton « Approve response » du bas
}

// Onglet « Analyse IA » : explication, risque, action proposée et décision humaine (bac à sable).
export default function AiPanel({ alert, onStatus, approveRequest = 0 }: AiPanelProps) {
  const [run, setRun] = useState<AlertRun | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Decision | null>(null); // décision en attente de confirmation
  const [comment, setComment] = useState("");
  const decisionRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    getOrStartRun(alert)
      .then((r) => { if (!cancelled) { setRun(r); onStatus(r.status); } })
      .catch((e: unknown) => !cancelled && setError(errorMessage(e)));
    return () => { cancelled = true; };
  }, [alert, onStatus]);

  // Le bouton du bas ouvre directement la confirmation (jamais d'envoi sans « Confirm »).
  useEffect(() => {
    if (approveRequest > 0 && run?.status === "awaiting_approval" && run.proposed_action) setPending("approved");
  }, [approveRequest, run]);
  useEffect(() => {
    if (pending) decisionRef.current?.scrollIntoView?.({ behavior: "smooth", block: "center" });
  }, [pending]);

  async function confirm() {
    if (!run || !pending) return;
    setBusy(true);
    setError("");
    try {
      await loadAuthMode();
      const done = await decide(run.thread_id, pending, currentUser().slice(0, 64) || "analyst", comment);
      setRun(done);
      onStatus(done.status);
      setPending(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  if (error && !run) return <p role="alert" className="error">{error}</p>;
  if (!run) return <p className="muted">Analysis in progress…</p>;
  const { triage, risk, proposed_action: action } = run;
  const label = pending === "approved" ? "Approve" : "Reject";
  return (
    <div className="ai">
      <p className={`mode ${run.mode}`}>
        {run.mode === "stub" ? "Demo stub: keyword classifier, no model loaded" : "Real language model"}
      </p>
      <h3>Explanation</h3>
      <p>{run.explanation ?? "No explanation available."}</p>
      {triage && (
        <dl>
          <dt>Category</dt><dd>{triage.category}</dd>
          <dt>Estimated severity</dt><dd>{triage.severity}</dd>
          <dt>MITRE technique</dt><dd>{triage.mitre ?? "—"}</dd>
        </dl>
      )}
      {risk && (
        <>
          <h3>Risk: {risk.level} ({risk.score}/100)</h3>
          <div className="riskbar" role="img" aria-label={`Risk ${risk.score} out of 100`}><span style={{ width: `${risk.score}%` }} /></div>
          <p className="muted">{risk.justification}</p>
        </>
      )}
      <h3>Cited sources ({run.knowledge.length})</h3>
      <ol className="sources">
        {run.knowledge.map((k) => (
          <li key={k.index}><strong>[{k.index}] {k.ref}</strong> {k.title} <span className="muted">({k.source_type})</span>
            <p className="muted">{k.snippet}</p></li>
        ))}
        {run.knowledge.length === 0 && <li className="muted">No sources: the AI has nothing to assert.</li>}
      </ol>
      {run.findings.length > 0 && (
        <><h3>Investigation findings</h3><ul>{run.findings.map((f, i) => <li key={i}>{f}</li>)}</ul></>
      )}
      <h3>Recommended action</h3>
      {action ? (
        <div className="actioncard">
          <p><strong>{action.action_type}</strong> on <span className="mono">{action.target}</span></p>
          <p className="muted">{action.reason} · risk {action.risk_level}</p>
          <p className="muted">{action.dry_run ? "Simulation (dry-run): " : ""}Runs only in the sandbox; no real system is modified.</p>
        </div>
      ) : <p className="muted">No action recommended for this alert.</p>}
      <h3>Human decision <span className="muted">({run.status === "completed" && !run.approval ? "closed without action" : STATUS[run.status]})</span></h3>
      {error && <p role="alert" className="error">{error}</p>}
      {run.status === "awaiting_approval" && action && (
        <div className="decision" ref={decisionRef}>
          <label>Comment (optional)
            <input value={comment} maxLength={300} onChange={(e) => setComment(e.target.value)} disabled={busy} />
          </label>
          {!pending ? (
            <div className="actions">
              <button type="button" onClick={() => setPending("approved")}>Approve (sandbox)</button>
              <button type="button" className="ghost" onClick={() => setPending("rejected")}>Reject</button>
            </div>
          ) : (
            <div className="actions" role="group" aria-label="Confirmation">
              <span>{label} the action {action.action_type} on {action.target}?</span>
              <button type="button" onClick={confirm} disabled={busy}>{busy ? "Sending…" : "Confirm"}</button>
              <button type="button" className="ghost" onClick={() => setPending(null)} disabled={busy}>Cancel</button>
            </div>
          )}
        </div>
      )}
      {run.approval && (
        <p>
          Decision: <strong>{run.approval === "approved" ? "approved" : "rejected"}</strong>.{" "}
          {run.execution_result?.executed ? "Action executed in the sandbox." : "No action executed."}
        </p>
      )}
      <details><summary>Audit log ({run.audit.length})</summary><pre>{JSON.stringify(run.audit, null, 2)}</pre></details>
    </div>
  );
}
