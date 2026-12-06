import { useEffect, useState } from "react";
import { AuthError, investigate } from "./api.js";
import { Badge } from "./Incidents.jsx";
import { formatTime } from "./utils.js";

const dash = (v) => (v === null || v === undefined || v === "" ? "—" : v);

export default function Detail({ alertId, onSelect, onClose, onAuthError }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    setData(null);
    setError("");
    investigate(alertId)
      .then((d) => !cancelled && setData(d))
      .catch((e) => {
        if (cancelled) return;
        if (e instanceof AuthError) onAuthError(e.message);
        else setError(e.message);
      });
    return () => { cancelled = true; };
  }, [alertId, onAuthError]);

  return (
    <aside className="card detail" aria-label="Détail de l'incident">
      <div className="detail-head">
        <h2>Détail de l'incident</h2>
        <button type="button" className="ghost" onClick={onClose} aria-label="Fermer le détail">✕</button>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {!data && !error && <p className="muted">Chargement…</p>}
      {data && (
        <>
          <p className="rule">{data.alert.rule_desc}</p>
          <dl>
            <dt>Gravité</dt><dd><Badge severity={data.alert.severity} /></dd>
            <dt>Date</dt><dd>{formatTime(data.alert.timestamp)}</dd>
            <dt>Identifiant</dt><dd className="mono">{data.alert.alert_id}</dd>
            <dt>Règle Wazuh</dt><dd>{dash(data.alert.rule_id)}</dd>
            <dt>Machine</dt><dd>{dash(data.alert.hostname)}</dd>
            <dt>IP source → cible</dt><dd>{dash(data.alert.src_ip)} → {dash(data.alert.dst_ip)}</dd>
            <dt>Utilisateur</dt><dd>{dash(data.alert.user)}</dd>
            <dt>Technique MITRE</dt><dd>{dash(data.alert.mitre_technique)}</dd>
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
          <div className="soon">
            <strong>À venir</strong>
            <p className="muted">Graphe de connaissances de l'incident, explication de l'IA et bouton d'approbation (semaine 7).</p>
          </div>
        </>
      )}
    </aside>
  );
}
