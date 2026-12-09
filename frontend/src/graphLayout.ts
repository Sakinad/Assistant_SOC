import type { GraphLink, GraphNode, NodeType } from "./types";

// Disposition en colonnes, de gauche à droite : entités, alerte, technique, tactiques, groupes et malwares.
export const NODE_W = 168;
export const NODE_H = 54;
const GAP_X = 34;
const GAP_Y = 14;
const COLUMN: Record<string, number> = { IP: 0, User: 0, Host: 0, Alert: 1, Technique: 2, Tactic: 3, IntrusionSet: 4, Malware: 4 };
export const TYPE_LABELS: Record<NodeType, string> = {
  IP: "IP", User: "Utilisateur", Host: "Machine", Alert: "Alerte", Technique: "Technique",
  Tactic: "Tactique", IntrusionSet: "Groupe d'attaquants", Malware: "Malware",
};

export function layoutGraph(nodes: GraphNode[], links: GraphLink[]) {
  const columns: GraphNode[][] = [];
  for (const n of nodes) (columns[COLUMN[n.type] ?? 4] ||= []).push(n);
  const tallest = Math.max(1, ...columns.filter(Boolean).map((c) => c.length));
  const height = tallest * (NODE_H + GAP_Y) - GAP_Y;
  const pos: Record<string, { x: number; y: number }> = {};
  columns.forEach((col, ci) => {
    if (!col) return;
    const top = (height - (col.length * (NODE_H + GAP_Y) - GAP_Y)) / 2;
    col.forEach((n, row) => { pos[n.id] = { x: ci * (NODE_W + GAP_X), y: top + row * (NODE_H + GAP_Y) }; });
  });
  const edges = links.filter((l) => pos[l.source] && pos[l.target]).map((l) => {
    const s = pos[l.source], t = pos[l.target];
    const fromRight = s.x < t.x;
    const x1 = fromRight ? s.x + NODE_W : s.x, x2 = fromRight ? t.x : t.x + NODE_W;
    const y1 = s.y + NODE_H / 2, y2 = t.y + NODE_H / 2, mid = (x1 + x2) / 2;
    return { ...l, d: `M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`, lx: mid, ly: (y1 + y2) / 2 };
  });
  return { pos, edges, width: columns.length * (NODE_W + GAP_X) - GAP_X, height };
}

// Coupe un libellé en 2 lignes au plus (aux espaces) ; le libellé complet reste dans l'infobulle.
export function wrapLabel(text: unknown, max = 24): string[] {
  const lines = [""];
  for (const word of String(text).split(" ")) {
    const joined = `${lines[lines.length - 1]} ${word}`.trim();
    if (joined.length <= max) lines[lines.length - 1] = joined;
    else if (lines.length < 2) lines.push(word);
    else lines[1] = `${lines[1]} ${word}`;
  }
  return lines.filter(Boolean).slice(0, 2).map((l) => (l.length > max ? `${l.slice(0, max - 1)}…` : l));
}
