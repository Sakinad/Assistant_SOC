import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { STATUS } from "./AiPanel";
import { errorMessage } from "./api";
import { listRuns } from "./soc";
import type { AlertRun, AuditStep, RunStatus } from "./types";
import { formatTime } from "./utils";

const json = (v: unknown) => (v === undefined ? "—" : JSON.stringify(v));
const lastTime = (run: AlertRun) => run.audit.map((s) => s.timestamp).filter(Boolean).pop() ?? null;

function Step({ step }: { step: AuditStep }) {
  return (
    <li className="step">
      <p>
        <span className="mono muted">{formatTime(step.timestamp)}</span> <strong>{step.agent_name}</strong>{" "}
        <span className="muted">{step.model ?? "sans modèle"}</span>
        {step.latency_ms != null && <span className="muted"> {Math.round(step.latency_ms)} ms</span>}
      </p>
      {(step.tool_calls ?? []).map((c, i) => (
        <p key={i} className="muted mono">outil {c.tool}({json(c.args)}){c.result != null ? ` donne ${json(c.result)}` : ""}</p>
      ))}
      <details><summary>Entrée et sortie (JSON)</summary><pre>{JSON.stringify({ input: step.input, output: step.output }, null, 2)}</pre></details>
    </li>
  );
}

// Écran d'audit : toutes les analyses du workflow, avec la chaîne d'étapes (agents, modèle, outils).
export default function AuditView() {
  const [runs, setRuns] = useState<AlertRun[] | null>(null);
  const [error, setError] = useState("");
  const [status, setStatus] = useState<"" | RunStatus>("");
  const [open, setOpen] = useState<string | null>(null);

  const load = useCallback(() => {
    setError("");
    listRuns().then(setRuns).catch((e: unknown) => setError(errorMessage(e)));
  }, []);
  useEffect(load, [load]);

  const rows = useMemo(() => (runs ?? []).filter((r) => !status || r.status === status), [runs, status]);
  return (
    <section className="audit" aria-label="Journal d'audit">
      <div className="filters audit-bar">
        <select aria-label="Statut" value={status} onChange={(e) => setStatus(e.target.value as "" | RunStatus)}>
          <option value="">Tous les statuts</option>
          {(Object.keys(STATUS) as RunStatus[]).map((s) => <option key={s} value={s}>{STATUS[s]}</option>)}
        </select>
        <button type="button" className="ghost" onClick={load}>Actualiser</button>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {!runs && !error && <p className="muted">Chargement du journal…</p>}
      {runs && <p className="muted">{rows.length} analyse(s) sur {runs.length}. Les analyses sont gardées en mémoire par l'API : elles disparaissent à son redémarrage.</p>}
      <div className="table-wrap">
        <table>
          <thead><tr><th>Date</th><th>Alerte</th><th>Mode</th><th>Triage</th><th>Risque</th><th>Action proposée</th><th>Statut</th><th>Décision</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <Fragment key={r.thread_id}>
                <tr tabIndex={0} className={open === r.thread_id ? "selected" : ""} aria-expanded={open === r.thread_id}
                    onClick={() => setOpen(open === r.thread_id ? null : r.thread_id)}
                    onKeyDown={(e) => e.key === "Enter" && setOpen(open === r.thread_id ? null : r.thread_id)}>
                  <td className="nowrap">{formatTime(lastTime(r))}</td>
                  <td className="mono">{r.alert_id}</td>
                  <td><span className={`mode ${r.mode}`}>{r.mode === "stub" ? "factice" : "modèle"}</span></td>
                  <td>{r.triage ? `${r.triage.category} / ${r.triage.severity}` : "—"}</td>
                  <td>{r.risk ? `${r.risk.level} (${r.risk.score})` : "—"}</td>
                  <td>{r.proposed_action ? `${r.proposed_action.action_type} ${r.proposed_action.target}` : "aucune"}</td>
                  <td>{r.status === "completed" && !r.approval ? "clôturée sans action" : STATUS[r.status]}</td>
                  <td>{r.approval ? `${r.approval === "approved" ? "approuvée" : "rejetée"}, ${r.execution_result?.executed ? "exécutée (bac à sable)" : "non exécutée"}` : "—"}</td>
                </tr>
                {open === r.thread_id && (
                  <tr className="timeline-row"><td colSpan={8}><ol className="timeline" aria-label={`Étapes de ${r.alert_id}`}>{r.audit.map((s, i) => <Step key={i} step={s} />)}</ol></td></tr>
                )}
              </Fragment>
            ))}
            {runs && rows.length === 0 && <tr><td colSpan={8} className="muted">Aucune analyse : ouvre un incident et clique sur « Expliquer avec l'IA ».</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}
