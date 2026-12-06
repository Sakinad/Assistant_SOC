// Appels à l'API FastAPI de Sakina, via le proxy de Vite (/api -> http://127.0.0.1:8000).
const BASE = "/api";

export class AuthError extends Error {}

const NOT_FOUND = "Introuvable.";

// Le jeton vit uniquement dans sessionStorage (effacé à la fermeture de l'onglet).
const getToken = () => sessionStorage.getItem("token");

export const hasToken = () => Boolean(getToken());

export function logout() {
  sessionStorage.removeItem("token");
}

async function send(path, options = {}) {
  try {
    return await fetch(BASE + path, options);
  } catch {
    throw new Error("API injoignable : vérifie que uvicorn tourne sur le port 8000.");
  }
}

async function request(path) {
  const token = getToken();
  const res = await send(path, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (res.status === 401) {
    logout();
    throw new AuthError("Session expirée, reconnecte-toi.");
  }
  if (res.status === 404) throw new Error(NOT_FOUND);
  if (res.status === 503) throw new Error("Neo4j indisponible : démarre l'instance dans Neo4j Desktop.");
  if (!res.ok) throw new Error(`Erreur de l'API (${res.status}).`);
  return res.json();
}

export async function login(username, password) {
  const res = await send("/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username, password }),
  });
  if (res.status === 401) throw new Error("Identifiants incorrects.");
  if (!res.ok) throw new Error(`Erreur de l'API (${res.status}).`);
  sessionStorage.setItem("token", (await res.json()).access_token);
}

export const listIncidents = (limit = 500) => request(`/incidents?limit=${limit}`);
export const investigate = (alertId) =>
  request(`/incidents/${encodeURIComponent(alertId)}/investigate`);

export async function incidentGraph(alertId) {
  try {
    return await request(`/incidents/${encodeURIComponent(alertId)}/graph`);
  } catch (e) {
    if (e.message === NOT_FOUND) throw new Error("Le graphe n'est pas disponible : la route /graph n'est pas installée sur l'API.");
    throw e;
  }
}
