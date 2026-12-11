import { useEffect, useRef, useState } from "react";
import { currentUser, errorMessage } from "./api";
import { decide, getOrStartRun } from "./soc";
import type { AlertRun, Decision, Incident, RunStatus } from "./types";

export const STATUS: Record<RunStatus, string> = {
  awaiting_approval: "En attente d'approbation", completed: "Décision enregistrée", failed: "Échec",
};

interface AiPanelProps {
  alert: Incident;
  onStatus: (status: RunStatus | null) => void;
  approveRequest?: number; // incrémenté par le bouton « Approuver la réponse » du bas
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

  // Le bouton du bas ouvre directement la confirmation (jamais d'envoi sans « Confirmer »).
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
      const done = await decide(run.thread_id, pending, currentUser().slice(0, 64) || "analyste", comment);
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
  if (!run) return <p className="muted">Analyse en cours…</p>;
  const { triage, risk, proposed_action: action } = run;
  const label = pending === "approved" ? "Approuver" : "Rejeter";
  return (
    <div className="ai">
      <p className={`mode ${run.mode}`}>
        {run.mode === "stub" ? "Modèle factice (démo) : classeur par mots-clés, aucun modèle chargé" : "Modèle de langage réel"}
      </p>
      <h3>Explication</h3>
      <p>{run.explanation ?? "Aucune explication disponible."}</p>
      {triage && (
        <dl>
          <dt>Catégorie</dt><dd>{triage.category}</dd>
          <dt>Gravité estimée</dt><dd>{triage.severity}</dd>
          <dt>Technique MITRE</dt><dd>{triage.mitre ?? "—"}</dd>
        </dl>
      )}
      {risk && (
        <>
          <h3>Risque : {risk.level} ({risk.score}/100)</h3>
          <div className="riskbar" role="img" aria-label={`Risque ${risk.score} sur 100`}><span style={{ width: `${risk.score}%` }} /></div>
          <p className="muted">{risk.justification}</p>
        </>
      )}
      <h3>Sources citées ({run.knowledge.length})</h3>
      <ol className="sources">
        {run.knowledge.map((k) => (
          <li key={k.index}><strong>[{k.index}] {k.ref}</strong> {k.title} <span className="muted">({k.source_type})</span>
            <p className="muted">{k.snippet}</p></li>
        ))}
        {run.knowledge.length === 0 && <li className="muted">Aucune source : l'IA n'a rien à affirmer.</li>}
      </ol>
      {run.findings.length > 0 && (
        <><h3>Constats de l'investigation</h3><ul>{run.findings.map((f, i) => <li key={i}>{f}</li>)}</ul></>
      )}
      <h3>Action recommandée</h3>
      {action ? (
        <div className="actioncard">
          <p><strong>{action.action_type}</strong> sur <span className="mono">{action.target}</span></p>
          <p className="muted">{action.reason} · risque {action.risk_level}</p>
          <p className="muted">{action.dry_run ? "Simulation (dry-run) : " : ""}exécutée uniquement dans le bac à sable, aucun système réel n'est modifié.</p>
        </div>
      ) : <p className="muted">Aucune action recommandée pour cette alerte.</p>}
      <h3>Décision humaine <span className="muted">({run.status === "completed" && !run.approval ? "clôturée sans action" : STATUS[run.status]})</span></h3>
      {error && <p role="alert" className="error">{error}</p>}
      {run.status === "awaiting_approval" && action && (
        <div className="decision" ref={decisionRef}>
          <label>Commentaire (facultatif)
            <input value={comment} maxLength={300} onChange={(e) => setComment(e.target.value)} disabled={busy} />
          </label>
          {!pending ? (
            <div className="actions">
              <button type="button" onClick={() => setPending("approved")}>Approuver (bac à sable)</button>
              <button type="button" className="ghost" onClick={() => setPending("rejected")}>Rejeter</button>
            </div>
          ) : (
            <div className="actions" role="group" aria-label="Confirmation">
              <span>{label} l'action « {action.action_type} » sur {action.target} ?</span>
              <button type="button" onClick={confirm} disabled={busy}>{busy ? "Envoi…" : "Confirmer"}</button>
              <button type="button" className="ghost" onClick={() => setPending(null)} disabled={busy}>Annuler</button>
            </div>
          )}
        </div>
      )}
      {run.approval && (
        <p>
          Décision : <strong>{run.approval === "approved" ? "approuvée" : "rejetée"}</strong>.{" "}
          {run.execution_result?.executed ? "Action exécutée dans le bac à sable." : "Aucune action exécutée."}
        </p>
      )}
      <details><summary>Journal d'audit ({run.audit.length})</summary><pre>{JSON.stringify(run.audit, null, 2)}</pre></details>
    </div>
  );
}
