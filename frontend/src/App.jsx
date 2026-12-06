import { useCallback, useEffect, useMemo, useState } from "react";
import { AuthError, hasToken, listIncidents, login, logout } from "./api.js";
import Detail from "./Detail.jsx";
import Incidents from "./Incidents.jsx";
import Login from "./Login.jsx";
import { LEVELS, applyFilters, kpis, levelOf, uniqueSorted } from "./utils.js";

const NO_FILTERS = { query: "", level: "", technique: "", host: "" };

export default function App() {
  const [authed, setAuthed] = useState(hasToken());
  const [message, setMessage] = useState("");
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [filters, setFilters] = useState(NO_FILTERS);
  const [selectedId, setSelectedId] = useState(null);

  const handleAuthError = useCallback((text) => {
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
      else setMessage(e.message);
    } finally {
      setLoading(false);
    }
  }, [handleAuthError]);

  useEffect(() => { if (authed) load(); }, [authed, load]);

  async function handleLogin(username, password) {
    try {
      await login(username, password);
      setMessage("");
      setAuthed(true);
    } catch (e) {
      setMessage(e.message);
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
        <div className="actions">
          <button type="button" className="ghost" onClick={load} disabled={loading}>{loading ? "Chargement…" : "Actualiser"}</button>
          <button type="button" className="ghost" onClick={() => handleAuthError("")}>Se déconnecter</button>
        </div>
      </header>
      {message && <p role="alert" className="error banner">{message}</p>}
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
      <div className={`layout ${selectedId ? "with-detail" : ""}`}>
        <Incidents
          rows={rows} total={incidents.length} filters={filters} setFilters={setFilters}
          options={options} selectedId={selectedId} onSelect={setSelectedId}
        />
        {selectedId && (
          <Detail alertId={selectedId} onSelect={setSelectedId} onClose={() => setSelectedId(null)} onAuthError={handleAuthError} />
        )}
      </div>
    </div>
  );
}
