import { useCallback, useEffect, useState } from "react";
import { decide, getAlert } from "../api";
import type { Run } from "../types";

export default function Detail({
  threadId,
  onChanged,
}: {
  threadId: string;
  onChanged: () => void;
}) {
  const [run, setRun] = useState<Run | null>(null);
  const [approver, setApprover] = useState("analyste");
  const [comment, setComment] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setRun(await getAlert(threadId));
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "lecture impossible");
    }
  }, [threadId]);

  useEffect(() => {
    load();
  }, [load]);

  const submit = async (decision: "approved" | "rejected") => {
    setBusy(true);
    try {
      const updated = await decide(threadId, decision, approver, comment || undefined);
      setRun(updated);
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "décision refusée");
    } finally {
      setBusy(false);
    }
  };

  if (error && !run) return <p className="error">{error}</p>;
  if (!run) return <p className="empty">Chargement…</p>;

  const pending = run.status === "awaiting_approval";

  return (
    <div className="detail">
      <section className="card">
        <h2>
          {run.alert_id} <span className={`status ${run.status}`}>{run.status}</span>
        </h2>
        <dl>
          <dt>Catégorie</dt>
          <dd>{run.triage?.category ?? "—"}</dd>
          <dt>Sévérité</dt>
          <dd>{run.triage?.severity ?? "—"}</dd>
          <dt>Technique</dt>
          <dd className="mono">{run.triage?.mitre ?? "—"}</dd>
          <dt>Risque</dt>
          <dd>
            {run.risk ? `${run.risk.score}/100 — ${run.risk.level}` : "—"}
            {run.risk?.justification ? (
              <span className="muted"> · {run.risk.justification}</span>
            ) : null}
          </dd>
          <dt>Action</dt>
          <dd>
            {run.proposed_action
              ? `${run.proposed_action.action_type} ${
                  run.proposed_action.target ? `→ ${run.proposed_action.target}` : ""
                }`
              : "—"}
          </dd>
          <dt>Approbation</dt>
          <dd>{run.approval ?? (pending ? "en attente" : "—")}</dd>
        </dl>
        {run.explanation && (
          <p className="explanation">
            <span className={`pill ${run.mode}`}>
              {run.mode === "stub" ? "modèle factice" : "modèle réel"}
            </span>{" "}
            {run.explanation}
          </p>
        )}
      </section>

      <section className="card">
        <h3>Passages cités</h3>
        {run.knowledge.length === 0 && <p className="empty">Aucun passage rattaché.</p>}
        <ol className="sources">
          {run.knowledge.map((item) => (
            <li key={item.chunk_id ?? item.index}>
              <div className="source-head">
                <span className="mono ref">{item.ref}</span>
                <span className="muted">{item.title}</span>
                <span className={`pill ${item.source_type}`}>{item.source_type}</span>
                <span className="score">{item.score}</span>
              </div>
              <p>{item.snippet}</p>
            </li>
          ))}
        </ol>
      </section>

      {pending && (
        <section className="card decision">
          <h3>Décision humaine</h3>
          <p className="muted">
            L'action ne s'exécute qu'après approbation, dans le sandbox, et reste tracée.
          </p>
          <div className="row">
            <label>
              Approbateur
              <input value={approver} onChange={(event) => setApprover(event.target.value)} />
            </label>
            <label className="grow">
              Commentaire
              <input
                placeholder="motif de la décision"
                value={comment}
                onChange={(event) => setComment(event.target.value)}
              />
            </label>
          </div>
          <div className="row">
            <button className="approve" disabled={busy} onClick={() => submit("approved")}>
              Approuver
            </button>
            <button className="reject" disabled={busy} onClick={() => submit("rejected")}>
              Rejeter
            </button>
          </div>
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {run.execution_result && (
        <section className="card">
          <h3>Exécution</h3>
          <pre>{JSON.stringify(run.execution_result, null, 2)}</pre>
        </section>
      )}

      <section className="card">
        <h3>Journal d'audit ({run.audit.length})</h3>
        <pre className="audit">{JSON.stringify(run.audit, null, 2)}</pre>
      </section>
    </div>
  );
}
