// Client de l'API du workflow de Maroua, via le proxy /soc de Vite (voir vite.config.ts).
import type { AlertRun, Decision, Incident } from "./types";

const UNREACHABLE = "API du workflow injoignable : lance « python scripts/serve_api.py --port 8001 ».";
const MESSAGES: Record<number, string> = {
  401: "Jeton de l'API du workflow refusé : vérifie CYBERSOC_API_TOKEN dans frontend/.env.local.",
  404: "Analyse introuvable.",
  409: "Cette alerte a déjà fait l'objet d'une décision.",
  422: "Requête refusée par l'API du workflow (champ invalide).",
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
  throw new Error(MESSAGES[res.status] ?? (detail || `Erreur de l'API du workflow (${res.status}).`));
}

const toRun = (res: Response) => parse<AlertRun>(res);

const post = (path: string, payload: unknown) =>
  call(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });

// Chargements en cours, par alerte : deux appels simultanés (React StrictMode, effet relancé)
// partagent la même requête au lieu de démarrer deux workflows.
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

  // Le démarrage a échoué (ex. 500 « workflow already exists ») : un autre appel a peut-être gagné.
  const retry = await call(path);
  if (retry.ok) return toRun(retry);
  return toRun(started); // vraie erreur : on affiche le message d'origine
}

// Reprend l'analyse existante de l'alerte, sinon la démarre (évite de relancer le workflow).
export function getOrStartRun(alert: Incident): Promise<AlertRun> {
  const key = alert.alert_id;
  const running = inflight.get(key);
  if (running) return running;
  const p = loadOrStart(alert).finally(() => inflight.delete(key));
  inflight.set(key, p);
  return p;
}

export async function decide(threadId: string, decision: Decision, approver: string, comment: string) {
  return toRun(await post(`/alerts/${encodeURIComponent(threadId)}/decision`, {
    decision, approver, ...(comment ? { comment } : {}),
  }));
}

// Toutes les analyses connues du workflow, la plus récente d'abord.
export const listRuns = async () => parse<AlertRun[]>(await call("/alerts"));
