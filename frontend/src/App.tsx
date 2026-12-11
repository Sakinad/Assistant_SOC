import { useCallback, useEffect, useMemo, useState } from "react";
import { AuthError, errorMessage, hasToken, listIncidents, login, logout } from "./api";
import type { Filters, Incident } from "./types";
import AuditView from "./AuditView";
import Detail from "./Detail";
import Incidents from "./Incidents";
import Login from "./Login";
import { LEVELS, applyFilters, kpis, levelOf, uniqueSorted } from "./utils";

const NO_FILTERS: Filters = { query: "", level: "", technique: "", host: "" };

export default function App() {
  const [authed, setAuthed] = useState(hasToken());
  const [message, setMessage] = useState("");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(false);
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [view, setView] = useState<"incidents" | "audit">("incidents");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const handleAuthError = useCallback((text: string) => {
    logout();
    setAuthed(false);
    setSelectedId(null);
    setMessage(text);
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setIncidents(await listIncidents());
      setMessage("");
    } catch (e) {
      if (e instanceof AuthError) handleAuthError(e.message);
      else setMessage(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, [handleAuthError]);

  useEffect(() => { if (authed) load(); }, [authed, load]);

  async function handleLogin(username: string, password: string) {
    try {
      await login(username, password);
      setMessage("");
      setAuthed(true);
    } catch (e) {
      setMessage(errorMessage(e));
    }
  }

  const rows = useMemo(() => applyFilters(incidents, filters), [incidents, filters]);
  const options = useMemo(
    () => ({ techniques: uniqueSorted(incidents, "mitre_technique"), hosts: uniqueSorted(incidents, "hostname") }),
    [incidents],
  );
  const stats = useMemo(() => kpis(incidents), [incidents]);
  const dist = useMemo(
    () => LEVELS.map((l) => ({ ...l, count: incidents.filter((i) => levelOf(i.severity).key === l.key).length })),
    [incidents],
  );

  if (!authed) return <Login onSubmit={handleLogin} message={message} />;

  return (
    <div className="app">
      <header className="topbar">
        <h1><span className="logo" aria-hidden="true" />CyberSOC AI <span className="muted">Incidents</span></h1>
        <nav className="tabs nav" aria-label="Sections">
          <button type="button" className={view === "incidents" ? "on" : ""} aria-current={view === "incidents" ? "page" : undefined} onClick={() => setView("incidents")}>Incidents</button>
          <button type="button" className={view === "audit" ? "on" : ""} aria-current={view === "audit" ? "page" : undefined} onClick={() => setView("audit")}>Audit</button>
        </nav>
        <div className="actions">
          <button type="button" className="ghost" onClick={load} disabled={loading}>{loading ? "Chargement…" : "Actualiser"}</button>
          <button type="button" className="ghost" onClick={() => handleAuthError("")}>Se déconnecter</button>
        </div>
      </header>
      {message && <p role="alert" className="error banner">{message}</p>}
      {view === "audit" ? <AuditView /> : (
        <>
      <section className="posture" aria-label="Répartition par gravité">
        <div className="posture-head">
          <p><strong>{stats.total}</strong> incidents, dont <strong>{stats.urgent}</strong> de gravité élevée ou critique</p>
          <p className="muted">{stats.hosts} machine(s) touchée(s), {stats.techniques} technique(s) MITRE</p>
        </div>
        <div className="dist" role="img" aria-label={dist.map((d) => `${d.label} : ${d.count}`).join(", ")}>
          {dist.filter((d) => d.count > 0).map((d) => <span key={d.key} className={`seg ${d.key}`} style={{ flexGrow: d.count }} title={`${d.label} : ${d.count}`} />)}
        </div>
        <ul className="legend">
          {dist.map((d) => <li key={d.key}><span className={`dot ${d.key}`} />{d.label}<b>{d.count}</b></li>)}
        </ul>
      </section>
      <Incidents
        rows={rows} total={incidents.length} filters={filters} setFilters={setFilters}
        options={options} selectedId={selectedId} onSelect={setSelectedId}
      />
      {selectedId && (
        <Detail alertId={selectedId} onSelect={setSelectedId} onClose={() => setSelectedId(null)} onAuthError={handleAuthError} />
      )}
        </>
      )}
    </div>
  );
}
