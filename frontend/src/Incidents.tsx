import type { Filters } from "./types";
import { LEVELS, formatTime, levelOf } from "./utils";

export function Badge({ severity }: { severity: number | null }) {
  const level = levelOf(severity);
  return <span className={`sev ${level.key}`}><i />{level.label} <small>{severity ?? "?"}</small></span>;
}

import type { Incident } from "./types";

interface IncidentsProps {
  rows: Incident[];
  total: number;
  filters: Filters;
  setFilters: (filters: Filters) => void;
  options: { techniques: string[]; hosts: string[] };
  selectedId: string | null;
  onSelect: (alertId: string) => void;
}

export default function Incidents({ rows, total, filters, setFilters, options, selectedId, onSelect }: IncidentsProps) {
  const set = (key: keyof Filters) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setFilters({ ...filters, [key]: e.target.value });
  return (
    <section>
      <div className="filters" role="search">
        <input aria-label="Search" placeholder="Search (rule, host, IP, user…)" value={filters.query} onChange={set("query")} />
        <select aria-label="Severity" value={filters.level} onChange={set("level")}>
          <option value="">All severities</option>
          {LEVELS.map((l) => <option key={l.key} value={l.key}>{l.label}</option>)}
        </select>
        <select aria-label="MITRE technique" value={filters.technique} onChange={set("technique")}>
          <option value="">All techniques</option>
          {options.techniques.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select aria-label="Host" value={filters.host} onChange={set("host")}>
          <option value="">All hosts</option>
          {options.hosts.map((h) => <option key={h} value={h}>{h}</option>)}
        </select>
      </div>
      <p className="muted">Showing {rows.length} of {total} incidents</p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Date</th><th>Severity</th><th>Rule</th><th>Host</th><th>Source IP</th><th>User</th><th>Technique</th></tr>
          </thead>
          <tbody>
            {rows.map((i) => (
              <tr
                key={i.alert_id}
                tabIndex={0}
                aria-selected={i.alert_id === selectedId}
                className={`row-${levelOf(i.severity).key}${i.alert_id === selectedId ? " selected" : ""}`}
                onClick={() => onSelect(i.alert_id)}
                onKeyDown={(e) => e.key === "Enter" && onSelect(i.alert_id)}
              >
                <td className="nowrap">{formatTime(i.timestamp)}</td>
                <td><Badge severity={i.severity} /></td>
                <td>{i.rule_desc}</td>
                <td>{i.hostname ?? "—"}</td>
                <td>{i.src_ip ?? "—"}</td>
                <td>{i.user ?? "—"}</td>
                <td>{i.mitre_technique ?? "—"}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={7} className="muted">Aucun incident ne correspond aux filtres.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}
