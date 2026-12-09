// Niveaux Wazuh (0 à 15) regroupés en 4 classes. C'est une convention de l'équipe, pas un standard Wazuh.
import type { Filters, Incident, LevelKey } from "./types";

export const LEVELS: { key: LevelKey; label: string; min: number }[] = [
  { key: "critical", label: "Critique", min: 12 },
  { key: "high", label: "Élevée", min: 8 },
  { key: "medium", label: "Moyenne", min: 4 },
  { key: "low", label: "Faible", min: 0 },
];

export function levelOf(severity: unknown) {
  const n = Number(severity);
  return LEVELS.find((l) => n >= l.min) ?? LEVELS[LEVELS.length - 1];
}

// Wazuh écrit « +0000 » : on le transforme en « +00:00 » pour que tous les navigateurs le lisent.
export function parseTime(ts: string | null | undefined): Date | null {
  if (!ts) return null;
  const d = new Date(String(ts).replace(/([+-]\d{2})(\d{2})$/, "$1:$2"));
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatTime(ts: string | null | undefined): string {
  const d = parseTime(ts);
  return d ? d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" }) : (ts ?? "—");
}

export function uniqueSorted(items: Incident[], key: "hostname" | "mitre_technique"): string[] {
  return [...new Set(items.map((i) => i[key]).filter((v): v is string => Boolean(v)))].sort();
}

export function applyFilters(
  incidents: Incident[],
  { query = "", level = "", technique = "", host = "" }: Partial<Filters>,
): Incident[] {
  const q = query.trim().toLowerCase();
  return incidents.filter((i) => {
    if (level && levelOf(i.severity).key !== level) return false;
    if (technique && i.mitre_technique !== technique) return false;
    if (host && i.hostname !== host) return false;
    if (!q) return true;
    return [i.rule_desc, i.hostname, i.src_ip, i.dst_ip, i.user, i.alert_id, i.mitre_technique]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q));
  });
}

export function kpis(incidents: Incident[]) {
  return {
    total: incidents.length,
    urgent: incidents.filter((i) => Number(i.severity) >= 8).length,
    hosts: uniqueSorted(incidents, "hostname").length,
    techniques: uniqueSorted(incidents, "mitre_technique").length,
  };
}
