import type { Run } from "../types";

const STATUS_LABEL: Record<string, string> = {
  awaiting_approval: "en attente",
  completed: "terminé",
  failed: "échec",
};

export default function Queue({ runs, onOpen }: { runs: Run[]; onOpen: (id: string) => void }) {
  if (runs.length === 0) {
    return (
      <p className="empty">
        Aucun incident. Démarre-en un avec <code>POST /alerts</code> ou le bouton ci-dessous.
      </p>
    );
  }

  return (
    <table className="queue">
      <thead>
        <tr>
          <th>Alerte</th>
          <th>Catégorie</th>
          <th>Sévérité</th>
          <th>Technique</th>
          <th>Risque</th>
          <th>Action proposée</th>
          <th>Statut</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((run) => {
          const risk = run.risk?.score ?? 0;
          const level = risk >= 70 ? "high" : risk >= 40 ? "medium" : "low";
          return (
            <tr key={run.thread_id} onClick={() => onOpen(run.thread_id)}>
              <td className="mono">{run.alert_id}</td>
              <td>{run.triage?.category ?? "—"}</td>
              <td>{run.triage?.severity ?? "—"}</td>
              <td className="mono">{run.triage?.mitre ?? "—"}</td>
              <td>
                <span className={`score ${level}`}>{risk}</span>
              </td>
              <td>{run.proposed_action?.action_type ?? "—"}</td>
              <td>
                <span className={`status ${run.status}`}>
                  {STATUS_LABEL[run.status] ?? run.status}
                </span>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
