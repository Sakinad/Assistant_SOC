import { useCallback, useEffect, useRef, useState } from "react";
import AiPanel from "./AiPanel";
import { AuthError, errorMessage, investigate } from "./api";
import type { Investigation, RunStatus } from "./types";
import GraphView from "./GraphView";
import { Badge } from "./Incidents";
import { formatTime } from "./utils";

const dash = (v: string | number | null | undefined) => (v === null || v === undefined || v === "" ? "—" : v);

// Fenêtre de détail d'un incident : résumé et événements liés à gauche, graphe Neo4j à droite.
interface DetailProps {
  alertId: string;
  onSelect: (alertId: string) => void;
  onClose: () => void;
  onAuthError: (message: string) => void;
}

export default function Detail({ alertId, onSelect, onClose, onAuthError }: DetailProps) {
  const [data, setData] = useState<Investigation | null>(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<"graph" | "ai">("graph");
  const [aiOpened, setAiOpened] = useState(false);
  const [runStatus, setRunStatus] = useState<RunStatus | null>(null);
  const onStatus = useCallback((s: RunStatus | null) => setRunStatus(s), []);
  const [approveRequest, setApproveRequest] = useState(0);
  const openAi = () => { setAiOpened(true); setTab("ai"); };
  const closeButton = useRef<HTMLButtonElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    let cancelled = false;
    setData(null);
    setError("");
    setRunStatus(null);
    investigate(alertId)
      .then((d) => !cancelled && setData(d))
      .catch((e: unknown) => {
        if (cancelled) return;
        if (e instanceof AuthError) onAuthError(e.message);
        else setError(errorMessage(e));
      });
    return () => { cancelled = true; };
  }, [alertId, onAuthError]);

  // Ouverture : bloque le défilement de la page, Échap ferme, le focus revient à la ligne cliquée.
  useEffect(() => {
    const previous = document.activeElement;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    closeButton.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && closeRef.current();
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = overflow;
      (previous as HTMLElement | null)?.focus?.();
    };
  }, []);

  const a = data?.alert;
  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-label="Détail de l'incident">
        <header className="modal-head">
          <div>
            {a ? <Badge severity={a.severity} /> : null}
            <h2>{a ? a.rule_desc : "Chargement de l'incident…"}</h2>
            {a && <p className="muted"><span>{formatTime(a.timestamp)}</span> <span className="mono">{a.alert_id}</span></p>}
          </div>
          <button ref={closeButton} type="button" className="ghost" onClick={onClose} aria-label="Fermer le détail">✕</button>
        </header>
        <div className="modal-body">
          <div className="side">
            {error && <p role="alert" className="error">{error}</p>}
            {a && (
              <>
                <dl>
                  <dt>Règle Wazuh</dt><dd>{dash(a.rule_id)}</dd>
                  <dt>Machine</dt><dd>{dash(a.hostname)}</dd>
                  <dt>IP source → cible</dt><dd>{dash(a.src_ip)} → {dash(a.dst_ip)}</dd>
                  <dt>Utilisateur</dt><dd>{dash(a.user)}</dd>
                  <dt>Technique MITRE</dt><dd>{dash(a.mitre_technique)}</dd>
                </dl>
                <h3>Événements liés ({data.related_events.length})</h3>
                <ul className="related">
                  {data.related_events.map((e) => (
                    <li key={e.alert_id}>
                      <button type="button" className="link" onClick={() => onSelect(e.alert_id)}>
                        <span className="muted">{formatTime(e.timestamp)}</span> {e.rule_desc}
                      </button>
                    </li>
                  ))}
                  {data.related_events.length === 0 && <li className="muted">Aucun événement lié.</li>}
                </ul>
              </>
            )}
          </div>
          <div className="stage">
            <div className="tabs" role="tablist" aria-label="Vue de l'incident">
              <button type="button" role="tab" aria-selected={tab === "graph"} className={tab === "graph" ? "on" : ""} onClick={() => setTab("graph")}>Graphe</button>
              <button type="button" role="tab" aria-selected={tab === "ai"} className={tab === "ai" ? "on" : ""} onClick={openAi}>Analyse IA</button>
            </div>
            <div hidden={tab !== "graph"}><GraphView alertId={alertId} onAuthError={onAuthError} /></div>
            {aiOpened && a && <div hidden={tab !== "ai"}><AiPanel key={alertId} alert={a} onStatus={onStatus} approveRequest={approveRequest} /></div>}
          </div>
        </div>
        <footer className="modal-foot">
          <span className="muted">Les actions s'exécutent uniquement dans un bac à sable (simulation).</span>
          <div className="actions">
            <button type="button" className="ghost" onClick={openAi}>Expliquer avec l'IA</button>
            <button type="button" onClick={() => { openAi(); setApproveRequest((n) => n + 1); }} disabled={runStatus !== "awaiting_approval"} title={runStatus === "awaiting_approval" ? "" : "Lance d'abord l'analyse IA"}>Approuver la réponse</button>
          </div>
        </footer>
      </div>
    </div>
  );
}
