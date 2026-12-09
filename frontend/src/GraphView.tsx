import { useEffect, useMemo, useRef, useState } from "react";
import { AuthError, errorMessage, incidentGraph } from "./api";
import type { Graph, NodeType } from "./types";
import { NODE_H, NODE_W, TYPE_LABELS, layoutGraph, wrapLabel } from "./graphLayout";

const ZOOM_MIN = 0.5;
const ZOOM_MAX = 2.5;
const ZOOM_STEP = 0.25;

interface GraphViewProps {
  alertId: string;
  onAuthError: (message: string) => void;
}

export default function GraphView({ alertId, onAuthError }: GraphViewProps) {
  const [graph, setGraph] = useState<Graph | null>(null);
  const [error, setError] = useState("");
  const [zoom, setZoom] = useState<number | null>(null); // null = ajusté à la largeur disponible
  const drag = useRef<{ x: number; y: number; left: number; top: number } | null>(null);

  useEffect(() => {
    let cancelled = false;
    setGraph(null);
    setError("");
    incidentGraph(alertId)
      .then((g) => !cancelled && setGraph(g))
      .catch((e: unknown) => {
        if (cancelled) return;
        if (e instanceof AuthError) onAuthError(e.message);
        else setError(errorMessage(e));
      });
    return () => { cancelled = true; };
  }, [alertId, onAuthError]);

  const layout = useMemo(() => (graph ? layoutGraph(graph.nodes, graph.links) : null), [graph]);
  const more = graph ? Object.entries(graph.more || {}).filter(([, n]) => (n ?? 0) > 0) : [];
  const types = graph ? (Object.keys(TYPE_LABELS) as NodeType[]).filter((t) => graph.nodes.some((n) => n.type === t)) : [];
  const current = zoom ?? 1;
  const step = (delta: number) => setZoom(Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, current + delta)));

  // Déplacement du graphe en le faisant glisser avec la souris.
  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    const box = e.currentTarget;
    drag.current = { x: e.clientX, y: e.clientY, left: box.scrollLeft, top: box.scrollTop };
    box.setPointerCapture?.(e.pointerId);
  };
  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!drag.current) return;
    e.currentTarget.scrollLeft = drag.current.left - (e.clientX - drag.current.x);
    e.currentTarget.scrollTop = drag.current.top - (e.clientY - drag.current.y);
  };
  const endDrag = () => { drag.current = null; };

  return (
    <section className="card graph" aria-label="Graphe de connaissances">
      <div className="graph-head">
        <div>
          <h2>Graphe de connaissances</h2>
          <p className="muted">Ce que Neo4j sait autour de cet incident. Fais glisser pour déplacer.</p>
        </div>
        {graph && layout && graph.found && (
          <div className="graph-tools" role="toolbar" aria-label="Zoom du graphe">
            <button type="button" className="ghost" onClick={() => step(-ZOOM_STEP)} disabled={current <= ZOOM_MIN} aria-label="Zoom arrière">−</button>
            <span className="zoom-level" aria-live="polite">{zoom === null ? "Ajusté" : `${Math.round(zoom * 100)} %`}</span>
            <button type="button" className="ghost" onClick={() => step(ZOOM_STEP)} disabled={current >= ZOOM_MAX} aria-label="Zoom avant">+</button>
            <button type="button" className="ghost" onClick={() => setZoom(1)} aria-label="Taille réelle">100 %</button>
            <button type="button" className="ghost" onClick={() => setZoom(null)} aria-label="Ajuster à la fenêtre">Ajuster</button>
          </div>
        )}
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {!graph && !error && <p className="muted">Chargement du graphe…</p>}
      {graph && !graph.found && (
        <p className="muted">Cette alerte n'est pas dans le graphe. Lance <code>python kg/import_alerts.py</code>.</p>
      )}
      {graph && layout && graph.found && (
        <>
          <ul className="legend graph-legend" aria-label="Légende des couleurs">
            {types.map((t) => <li key={t} className={`n-${t}`}><i className="sw" />{TYPE_LABELS[t]}</li>)}
          </ul>
          <div className="graph-scroll" onPointerDown={onPointerDown} onPointerMove={onPointerMove} onPointerUp={endDrag} onPointerCancel={endDrag}>
            <svg viewBox={`-6 -6 ${layout.width + 12} ${layout.height + 12}`} style={{ width: zoom === null ? "100%" : layout.width * zoom }}
                 role="img" aria-label={`Graphe de ${graph.nodes.length} éléments et ${graph.links.length} liens`}>
              {layout.edges.map((e, i) => (
                <g key={i} className="gedge">
                  <path d={e.d}><title>{e.label}</title></path>
                  {e.label !== "USES" && <text x={e.lx} y={e.ly - 3} textAnchor="middle">{e.label}</text>}
                </g>
              ))}
              {graph.nodes.map((n) => {
                const p = layout.pos[n.id];
                return (
                  <g key={n.id} className={`gnode n-${n.type}`} transform={`translate(${p.x},${p.y})`}>
                    <title>{`${TYPE_LABELS[n.type] ?? n.type} : ${n.label}`}</title>
                    <rect width={NODE_W} height={NODE_H} rx="8" />
                    <text x="10" y="16" className="gtype">{TYPE_LABELS[n.type] ?? n.type}</text>
                    {wrapLabel(n.label).map((line, k) => <text key={k} x="10" y={32 + k * 14}>{line}</text>)}
                  </g>
                );
              })}
            </svg>
          </div>
        </>
      )}
      {more.length > 0 && (
        <p className="muted">
          {more.map(([k, n]) => `+${n} ${k === "IntrusionSet" ? "autre(s) groupe(s)" : "autre(s) malware(s)"}`).join(", ")} non affiché(s).
        </p>
      )}
    </section>
  );
}
