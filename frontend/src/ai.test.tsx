import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import AiPanel from "./AiPanel";
import type { AlertRun, Incident } from "./types";

const ALERT = { alert_id: "lab-1", hostname: "victime-ubuntu", rule_id: "5760", rule_desc: "sshd: authentication failed.", src_ip: "192.168.56.20", dst_ip: null, user: null, severity: 10, timestamp: null } as Incident;
const RUN: AlertRun = {
  thread_id: "lab-1", status: "awaiting_approval", mode: "stub", alert_id: "lab-1",
  triage: { category: "brute_force", severity: "medium", mitre: "T1110" },
  explanation: "Matched the keyword. · Sources : [1] T1110",
  knowledge: [{ index: 1, ref: "T1110", title: "Brute Force", source_type: "attack", score: 19.3, chunk_id: null, snippet: "Brute Force ATT&CK" }],
  risk: { score: 45, level: "medium", justification: "severity medium (+30)" },
  proposed_action: { action_type: "block_ip", target: "192.168.56.20", reason: "brute force", risk_level: "medium", requires_approval: true, dry_run: true },
  findings: [], execution_result: null, approval: null, audit: [],
};
const DONE: AlertRun = { ...RUN, status: "completed", approval: "approved", execution_result: { executed: true } };

type Handler = (url: string, init?: RequestInit) => { status: number; body: unknown };
type Call = { url: string; init?: RequestInit };
function mock(handler: Handler): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const r = handler(url, init);
    return Promise.resolve({ ok: r.status < 400, status: r.status, json: () => Promise.resolve(r.body) });
  }));
  return calls;
}
beforeEach(() => sessionStorage.setItem("user", "karima"));
afterEach(() => { vi.unstubAllGlobals(); sessionStorage.clear(); });

test("démarre l'analyse, affiche le mode honnête, puis approuve après confirmation", async () => {
  const user = userEvent.setup();
  const statuses: unknown[] = [];
  const calls = mock((url, init) => {
    if (url === "/soc/health") return { status: 200, body: { approver_source: "request_body" } };
    if (url === "/soc/alerts/lab-1" && !init) return { status: 404, body: { detail: "unknown thread_id" } };
    if (url === "/soc/alerts") return { status: 200, body: RUN };
    return { status: 200, body: DONE };
});
  render(<AiPanel alert={ALERT} onStatus={(s) => statuses.push(s)} />);
  expect(await screen.findByText(/Demo stub/)).toBeInTheDocument();
  expect(screen.getByText("Matched the keyword. · Sources : [1] T1110")).toBeInTheDocument();
  expect(screen.getByText("Risk: medium (45/100)")).toBeInTheDocument();
  const start = calls.find((c) => c.url === "/soc/alerts");
  expect(JSON.parse(String(start?.init?.body))).toEqual({ alert_id: "lab-1", hostname: "victime-ubuntu", rule_id: "5760", rule_desc: "sshd: authentication failed.", src_ip: "192.168.56.20" });

  await user.type(screen.getByLabelText(/Comment/), "confirmé");
  await user.click(screen.getByRole("button", { name: "Approve (sandbox)" }));
  expect(calls.some((c) => c.url.endsWith("/decision"))).toBe(false); // pas d'envoi sans confirmation
  await user.click(screen.getByRole("button", { name: "Confirm" }));
  expect(await screen.findByText(/Action executed in the sandbox/)).toBeInTheDocument();
  const decision = calls.find((c) => c.url.endsWith("/decision"));
  expect(JSON.parse(String(decision?.init?.body))).toEqual({ decision: "approved", approver: "karima", comment: "confirmé" });
  expect(statuses).toEqual(["awaiting_approval", "completed"]);
  expect(screen.queryByRole("button", { name: "Approve (sandbox)" })).not.toBeInTheDocument();
});

test("reprend une analyse existante sans relancer le workflow, et sait rejeter", async () => {
  const user = userEvent.setup();
  const calls = mock((url) => (url.endsWith("/decision") ? { status: 200, body: { ...DONE, approval: "rejected", execution_result: { executed: false } } } : { status: 200, body: RUN }));
  render(<AiPanel alert={ALERT} onStatus={() => {}} />);
  await screen.findByText(/Demo stub/);
  expect(calls.some((c) => c.init?.method === "POST")).toBe(false);
  await user.click(screen.getByRole("button", { name: "Reject" }));
  await user.click(screen.getByRole("button", { name: "Confirm" }));
  expect(await screen.findByText(/No action executed/)).toBeInTheDocument();
});

test("erreurs lisibles : jeton refusé, API éteinte, décision déjà prise", async () => {
  mock(() => ({ status: 401, body: { detail: "invalid token" } }));
  const first = render(<AiPanel alert={ALERT} onStatus={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("CYBERSOC_API_TOKEN");
  first.unmount();
  vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("down"))));
  const second = render(<AiPanel alert={ALERT} onStatus={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("serve_api.py --port 8001");
  second.unmount();
  const user = userEvent.setup();
  mock((url) => (url.endsWith("/decision") ? { status: 409, body: { detail: "workflow is completed" } } : { status: 200, body: RUN }));
  render(<AiPanel alert={ALERT} onStatus={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Approve (sandbox)" }));
  await user.click(screen.getByRole("button", { name: "Confirm" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("already been made");
});

test("analyse closed without action : pas de « décision enregistrée » trompeuse", async () => {
  mock(() => ({ status: 200, body: { ...RUN, status: "completed", approval: null, proposed_action: null, execution_result: null } }));
  render(<AiPanel alert={ALERT} onStatus={() => {}} />);
  expect(await screen.findByText("(closed without action)")).toBeInTheDocument();
});

test("le bouton du bas ouvre la confirmation, sans rien envoyer avant « Confirm »", async () => {
  const user = userEvent.setup();
  const calls = mock((url) => (url.endsWith("/decision") ? { status: 200, body: DONE } : { status: 200, body: RUN }));
  const view = render(<AiPanel alert={ALERT} onStatus={() => {}} approveRequest={0} />);
  await screen.findByText(/Demo stub/);
  expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
  view.rerender(<AiPanel alert={ALERT} onStatus={() => {}} approveRequest={1} />);
  expect(await screen.findByText(/Approve the action block_ip on 192.168.56.20/)).toBeInTheDocument();
  expect(calls.some((c) => c.url.endsWith("/decision"))).toBe(false);
  await user.click(screen.getByRole("button", { name: "Confirm" }));
  expect(await screen.findByText(/Action executed in the sandbox/)).toBeInTheDocument();
});
