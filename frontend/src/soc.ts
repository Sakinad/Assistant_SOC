// Client de l'API du workflow de Maroua, via le proxy /soc de Vite (voir vite.config.ts).
import type { AlertRun, Decision, Incident } from "./types";

const UNREACHABLE = "Workflow API unreachable: run 'python scripts/serve_api.py --port 8001'.";
const MESSAGES: Record<number, string> = {
  401: "Workflow API token rejected: check CYBERSOC_API_TOKEN in frontend/.env.local.",
  404: "Analysis not found.",
  409: "A decision has already been made for this alert.",
  422: "Request rejected by the workflow API (invalid field).",
};

async function call(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(`/soc${path}`, init);
  } catch {
    throw new Error(UNREACHABLE);
  }
}

async function parse<T>(res: Response): Promise<T> {
  if (res.ok) return (await res.json()) as T;
  const body = await res.json().catch(() => null);
  const detail = typeof body?.detail === "string" ? body.detail : "";
  throw new Error(MESSAGES[res.status] ?? (detail || `Workflow API error (${res.status}).`));
}

const toRun = (res: Response) => parse<AlertRun>(res);

const post = (path: string, payload: unknown) =>
  call(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });

// All known workflow analyses, most recent first.// In-flight loads, per alert: two simultaneous calls (React StrictMode, re-run effect)
// share the same request instead of starting two workflows.
const inflight = new Map<string, Promise<AlertRun>>();

async function loadOrStart(alert: Incident): Promise<AlertRun> {
  const path = `/alerts/${encodeURIComponent(alert.alert_id)}`;
  const existing = await call(path);
  if (existing.status !== 404) return toRun(existing);

  const { alert_id, hostname, rule_id, rule_desc, src_ip, user } = alert;
  const payload = Object.fromEntries(
    Object.entries({ alert_id, hostname, rule_id, rule_desc, src_ip, user }).filter(([, v]) => v != null),
  );
  const started = await post("/alerts", payload);
  if (started.ok) return toRun(started);

  // Start failed (e.g. 500 "workflow already exists"): another call may have won, so re-read.
  const retry = await call(path);
  if (retry.ok) return toRun(retry);
  return toRun(started); // real error: show the original message
}

// Resumes the alert's existing analysis, otherwise starts it.
export function getOrStartRun(alert: Incident): Promise<AlertRun> {
  const key = alert.alert_id;
  const running = inflight.get(key);
  if (running) return running;
  const p = loadOrStart(alert).finally(() => inflight.delete(key));
  inflight.set(key, p);
  return p;
}

// Mode de l'API : en modes open/token, « approver » est obligatoire ; en mode users, il est interdit (403).
let approverFromBody = true;

export async function loadAuthMode(): Promise<void> {
  try {
    const h = await (await call("/health")).json();
    if (typeof h?.approver_source === "string") approverFromBody = h.approver_source === "request_body";
  } catch { /* garde le mode hérité */ }
}

export async function decide(threadId: string, decision: Decision, approver: string, comment: string) {
  return toRun(await post(`/alerts/${encodeURIComponent(threadId)}/decision`, {
    decision,
    ...(approverFromBody ? { approver } : {}),
    ...(comment ? { comment } : {}),
  }));
}

// Toutes les analyses connues du workflow, la plus récente d'abord.
export const listRuns = async () => parse<AlertRun[]>(await call("/alerts"));
