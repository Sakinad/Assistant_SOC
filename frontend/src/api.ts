import type { Health, KnowledgeItem, Run } from "./types";

// Dev: Vite proxies /api to the FastAPI service (see vite.config.ts).
// Build: set VITE_API_URL to the deployed API origin.
const BASE = (import.meta.env.VITE_API_URL as string | undefined) ?? "/api";
const TOKEN_KEY = "cybersoc.token";

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) ?? "";
}

export function setToken(value: string): void {
  if (value) {
    localStorage.setItem(TOKEN_KEY, value);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  const token = getToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${BASE}${path}`, { ...init, headers });
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = (await response.json()) as { detail?: string };
      detail = body.detail ?? detail;
    } catch {
      // non-JSON error body: keep the status text
    }
    throw new ApiError(detail, response.status);
  }
  return (await response.json()) as T;
}

export const listAlerts = () => request<Run[]>("/alerts");

export const getAlert = (threadId: string) =>
  request<Run>(`/alerts/${encodeURIComponent(threadId)}`);

export const decide = (
  threadId: string,
  decision: "approved" | "rejected",
  approver: string,
  comment?: string,
) =>
  request<Run>(`/alerts/${encodeURIComponent(threadId)}/decision`, {
    method: "POST",
    body: JSON.stringify({ decision, approver, comment }),
  });

export const searchKnowledge = (query: string, topK = 5) =>
  request<KnowledgeItem[]>(
    `/knowledge/search?q=${encodeURIComponent(query)}&top_k=${topK}`,
  );

export const getHealth = () => request<Health>("/health");

export { ApiError };
