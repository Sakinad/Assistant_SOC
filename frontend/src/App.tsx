import { useCallback, useEffect, useState } from "react";
import { getHealth, listAlerts, setToken as persistToken, getToken } from "./api";
import type { Health, Run } from "./types";
import Queue from "./components/Queue";
import Detail from "./components/Detail";
import Knowledge from "./components/Knowledge";

type Tab = "queue" | "detail" | "knowledge";

export default function App() {
  const [tab, setTab] = useState<Tab>("queue");
  const [runs, setRuns] = useState<Run[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [token, setToken] = useState(getToken());
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setRuns(await listAlerts());
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "API injoignable");
    }
  }, []);

  useEffect(() => {
    getHealth().then(setHealth).catch(() => setHealth(null));
    refresh();
    const timer = window.setInterval(refresh, 5000);
    return () => window.clearInterval(timer);
  }, [refresh, token]);

  const open = (threadId: string) => {
    setSelected(threadId);
    setTab("detail");
  };

  return (
    <div className="app">
      <header>
        <div className="brand">
          <span className="dot" />
          <h1>CyberSOC AI</h1>
          <span className="sub">console analyste</span>
        </div>
        <div className="state">
          {health ? (
            <>
              <span className={`pill ${health.knowledge_backend}`}>{health.knowledge_backend}</span>
              <span className={`pill ${health.mode}`}>
                {health.mode === "stub" ? "modèle factice" : "modèle réel"}
              </span>
              <span className="pill">{health.model}</span>
              <span className="pill">{health.auth}</span>
              <span className="pill">{health.alerts_tracked} alertes</span>
            </>
          ) : (
            <span className="pill down">API hors ligne</span>
          )}
          <input
            aria-label="Jeton d'accès"
            className="token"
            placeholder="jeton (CYBERSOC_API_TOKEN)"
            value={token}
            onChange={(event) => {
              setToken(event.target.value);
              persistToken(event.target.value);
            }}
          />
        </div>
      </header>

      <nav>
        <button className={tab === "queue" ? "active" : ""} onClick={() => setTab("queue")}>
          File d'incidents <span className="count">{runs.length}</span>
        </button>
        <button
          className={tab === "detail" ? "active" : ""}
          onClick={() => setTab("detail")}
          disabled={!selected}
        >
          Détail
        </button>
        <button
          className={tab === "knowledge" ? "active" : ""}
          onClick={() => setTab("knowledge")}
        >
          Base de connaissances
        </button>
      </nav>

      {error && <p className="error">{error}</p>}

      <main>
        {tab === "queue" && <Queue runs={runs} onOpen={open} />}
        {tab === "detail" &&
          (selected ? (
            <Detail threadId={selected} onChanged={refresh} />
          ) : (
            <p className="empty">Choisis un incident dans la file.</p>
          ))}
        {tab === "knowledge" && <Knowledge />}
      </main>
    </div>
  );
}
