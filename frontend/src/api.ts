// Appels à l'API FastAPI de Sakina, via le proxy de Vite (/api -> http://127.0.0.1:8000).
import type { Graph, Incident, Investigation } from "./types";

const BASE = "/api";

export class AuthError extends Error {}

const NOT_FOUND = "Introuvable.";

// Le jeton vit uniquement dans sessionStorage (effacé à la fermeture de l'onglet).
const getToken = () => sessionStorage.getItem("token");

export const hasToken = () => Boolean(getToken());

export function logout() {
  sessionStorage.removeItem("token");
  sessionStorage.removeItem("user");
}

async function send(path: string, options: RequestInit = {}): Promise<Response> {
  try {
    return await fetch(BASE + path, options);
  } catch {
    throw new Error("API injoignable : vérifie que uvicorn tourne sur le port 8000.");
  }
}

async function request<T>(path: string): Promise<T> {
  const token = getToken();
  const res = await send(path, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (res.status === 401) {
    logout();
    throw new AuthError("Session expirée, reconnecte-toi.");
  }
  if (res.status === 404) throw new Error(NOT_FOUND);
  if (!res.ok) {
    // L'API explique ses erreurs dans « detail » (ex. 503 : Neo4j arrêté, module introuvable).
    const body = await res.json().catch(() => null);
    const detail = typeof body?.detail === "string" ? body.detail : "";
    if (res.status === 503) throw new Error(detail || "Neo4j indisponible : démarre l'instance dans Neo4j Desktop.");
    throw new Error(detail || `Erreur de l'API (${res.status}).`);
  }
  return res.json() as Promise<T>;
}

export async function login(username: string, password: string): Promise<void> {
  const res = await send("/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username, password }),
  });
  if (res.status === 401) throw new Error("Identifiants incorrects.");
  if (!res.ok) throw new Error(`Erreur de l'API (${res.status}).`);
  sessionStorage.setItem("token", (await res.json()).access_token);
  sessionStorage.setItem("user", username);
}

export const listIncidents = (limit = 500) => request<Incident[]>(`/incidents?limit=${limit}`);
export const investigate = (alertId: string) =>
  request<Investigation>(`/incidents/${encodeURIComponent(alertId)}/investigate`);

export async function incidentGraph(alertId: string): Promise<Graph> {
  try {
    return await request<Graph>(`/incidents/${encodeURIComponent(alertId)}/graph`);
  } catch (e) {
    if (e instanceof Error && e.message === NOT_FOUND) throw new Error("Le graphe n'est pas disponible : la route /graph n'est pas installée sur l'API.");
    throw e;
  }
}

export const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : String(e));

// Nom de l'utilisateur connecté, envoyé comme « approbateur ». Il est déclaré par le navigateur :
// l'API devra le tirer du JWT pour qu'il ne soit pas falsifiable (voir README).
export const currentUser = (): string => sessionStorage.getItem("user") ?? "";
