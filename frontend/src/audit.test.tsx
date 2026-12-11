import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "./App";
import AuditView from "./AuditView";
import type { AlertRun } from "./types";

const STEPS = [
  { agent_name: "triage", model: "stub-triage", latency_ms: 40.4, timestamp: "2026-12-10T20:53:27+00:00", tool_calls: [{ tool: "get_asset_criticality", args: { hostname: "h" }, result: "medium" }], input: { alert_text: "x" }, output: { path: "p" } },
  { agent_name: "audit", model: null, latency_ms: null, timestamp: "2026-12-10T20:53:28+00:00", tool_calls: [] },
];
const base = { mode: "stub", knowledge: [], findings: [], audit: STEPS, explanation: null } as const;
const RUNS = [
  { ...base, thread_id: "a1", alert_id: "a1", status: "completed", approval: "approved", execution_result: { executed: true }, triage: { category: "brute_force", severity: "medium", mitre: "T1110" }, risk: { score: 45, level: "medium", justification: "" }, proposed_action: { action_type: "block_ip", target: "1.2.3.4", reason: "", risk_level: "medium", requires_approval: true, dry_run: true } },
  { ...base, thread_id: "b2", alert_id: "b2", status: "completed", approval: null, execution_result: null, triage: { category: "benign", severity: "low", mitre: null }, risk: null, proposed_action: null },
  { ...base, thread_id: "c3", alert_id: "c3", status: "awaiting_approval", approval: null, execution_result: null, triage: null, risk: null, proposed_action: null },
] as unknown as AlertRun[];

function mock(status = 200, body: unknown = RUNS) {
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) })));
}
afterEach(() => { vi.unstubAllGlobals(); sessionStorage.clear(); });

test("liste les analyses, filtre par statut et déplie la chaîne d'étapes", async () => {
  const user = userEvent.setup();
  mock();
  render(<AuditView />);
  expect(await screen.findByText("3 analyse(s) sur 3.", { exact: false })).toBeInTheDocument();
  expect(screen.getByText("approuvée, exécutée (bac à sable)")).toBeInTheDocument();
  expect(screen.getByText("clôturée sans action")).toBeInTheDocument();
  expect(screen.getByText("block_ip 1.2.3.4")).toBeInTheDocument();

  await user.selectOptions(screen.getByLabelText("Statut"), "awaiting_approval");
  expect(screen.getByText("1 analyse(s) sur 3.", { exact: false })).toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Statut"), "");

  await user.click(screen.getByText("a1"));
  const timeline = await screen.findByRole("list", { name: "Étapes de a1" });
  expect(within(timeline).getByText("triage")).toBeInTheDocument();
  expect(within(timeline).getByText("stub-triage")).toBeInTheDocument();
  expect(within(timeline).getByText(/outil get_asset_criticality/)).toBeInTheDocument();
  expect(within(timeline).getByText("sans modèle")).toBeInTheDocument();
  await user.click(screen.getByText("a1"));
  expect(screen.queryByRole("list", { name: "Étapes de a1" })).not.toBeInTheDocument();
});

test("erreur lisible si l'API du workflow est éteinte", async () => {
  vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("down"))));
  render(<AuditView />);
  expect(await screen.findByRole("alert")).toHaveTextContent("serve_api.py --port 8001");
});

test("navigation : l'onglet Audit remplace la liste des incidents", async () => {
  const user = userEvent.setup();
  sessionStorage.setItem("token", "t");
  vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(url.startsWith("/soc") ? RUNS : []) })));
  render(<App />);
  expect(await screen.findByLabelText("Recherche")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Audit" }));
  expect(await screen.findByLabelText("Journal d'audit")).toBeInTheDocument();
  expect(screen.queryByLabelText("Recherche")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Incidents" }));
  expect(await screen.findByLabelText("Recherche")).toBeInTheDocument();
});
