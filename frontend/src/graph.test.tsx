import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import GraphView from "./GraphView";
import type { Graph } from "./types";
import { layoutGraph, wrapLabel } from "./graphLayout";

const GRAPH: Graph = {
  found: true, more: { IntrusionSet: 3, Malware: 0 },
  nodes: [
    { id: "Alert:A1", type: "Alert", label: "sshd: authentication failed." },
    { id: "Host:h", type: "Host", label: "victime-ubuntu" },
    { id: "Technique:T1110.001", type: "Technique", label: "T1110.001 Password Guessing" },
    { id: "Tactic:CA", type: "Tactic", label: "Credential Access" },
    { id: "IntrusionSet:APT28", type: "IntrusionSet", label: "APT28" },
  ],
  links: [
    { source: "Alert:A1", target: "Host:h", label: "TRIGGERED_ON" },
    { source: "Alert:A1", target: "Technique:T1110.001", label: "MAPPED_TO" },
    { source: "Technique:T1110.001", target: "Tactic:CA", label: "PART_OF" },
    { source: "IntrusionSet:APT28", target: "Technique:T1110.001", label: "USES" },
    { source: "Alert:A1", target: "Nœud:absent", label: "INVOLVES" },
  ],
};

function respond(status: number, body: unknown) {
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) })));
}
beforeEach(() => sessionStorage.setItem("token", "t"));
afterEach(() => { vi.unstubAllGlobals(); sessionStorage.clear(); });

test("disposition : tout nœud a une position, les liens vers un nœud inconnu sont ignorés", () => {
  const { pos, edges } = layoutGraph(GRAPH.nodes, GRAPH.links);
  expect(Object.keys(pos)).toHaveLength(5);
  expect(new Set(Object.values(pos).map((p) => `${p.x},${p.y}`)).size).toBe(5);
  expect(edges).toHaveLength(4);
});

test("affiche les nœuds, les relations et le nombre de groupes masqués", async () => {
  respond(200, GRAPH);
  render(<GraphView alertId="A1" onAuthError={() => {}} />);
  expect(await screen.findByText("victime-ubuntu")).toBeInTheDocument();
  expect(screen.getByText("Technique : T1110.001 Password Guessing")).toBeInTheDocument();
  expect(screen.getByText("T1110.001 Password")).toBeInTheDocument();
  expect(screen.getAllByText("PART_OF").length).toBeGreaterThan(0);
  expect(screen.getByText(/\+3 autre\(s\) groupe\(s\)/)).toBeInTheDocument();
});

test("alerte absente du graphe, route non installée, Neo4j arrêté", async () => {
  respond(200, { found: false, nodes: [], links: [], more: {} });
  const { unmount } = render(<GraphView alertId="A1" onAuthError={() => {}} />);
  expect(await screen.findByText(/n'est pas dans le graphe/)).toBeInTheDocument();
  unmount();
  respond(404, {});
  const second = render(<GraphView alertId="A1" onAuthError={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("route /graph n'est pas installée");
  second.unmount();
  respond(503, {});
  render(<GraphView alertId="A1" onAuthError={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Neo4j indisponible");
});

test("libellés longs : 2 lignes au plus, jamais vides", () => {
  expect(wrapLabel("T1110.001 Password Guessing")).toEqual(["T1110.001 Password", "Guessing"]);
  expect(wrapLabel("APT28")).toEqual(["APT28"]);
  expect(wrapLabel("x".repeat(60))).toHaveLength(1);
  expect(wrapLabel("a ".repeat(40)).length).toBeLessThanOrEqual(2);
  expect(wrapLabel("")).toEqual([]);
});

test("zoom : ajuster, taille réelle, agrandir, limites, légende des couleurs", async () => {
  const user = userEvent.setup();
  respond(200, GRAPH);
  render(<GraphView alertId="A1" onAuthError={() => {}} />);
  const svg = await screen.findByRole("img", { name: /Graphe de 5/ });
  const full = layoutGraph(GRAPH.nodes, GRAPH.links).width;
  expect(svg.style.width).toBe("100%");
  await user.click(screen.getByRole("button", { name: "Taille réelle" }));
  expect(svg.style.width).toBe(`${full}px`);
  await user.click(screen.getByRole("button", { name: "Zoom avant" }));
  expect(svg.style.width).toBe(`${full * 1.25}px`);
  expect(screen.getByText("125 %")).toBeInTheDocument();
  for (let i = 0; i < 6; i++) await user.click(screen.getByRole("button", { name: "Zoom avant" }));
  expect(screen.getByRole("button", { name: "Zoom avant" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Ajuster à la fenêtre" }));
  expect(svg.style.width).toBe("100%");
  const legend = screen.getByRole("list", { name: "Légende des couleurs" });
  expect(legend).toHaveTextContent("Groupe d'attaquants");
  expect(legend).toHaveTextContent("Tactique");
});
