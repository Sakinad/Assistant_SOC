export interface KnowledgeItem {
  index: number;
  ref: string;
  title: string;
  source_type: string;
  score: number;
  chunk_id: string;
  snippet: string;
}

export interface Triage {
  category: string;
  severity: string;
  mitre?: string | null;
  explanation?: string | null;
}

export interface Risk {
  alert_id: string;
  score: number;
  level: "low" | "medium" | "high";
  justification: string;
  signals: string[];
}

export type ActionType =
  | "block_ip" | "isolate_host" | "disable_user" | "create_ticket" | "collect_logs";

export interface ProposedAction {
  alert_id?: string | null;
  action_type: ActionType;
  target: string;
  reason: string;
  risk_level: "low" | "medium" | "high";
  requires_approval: true;
  dry_run: boolean;
}

export interface Run {
  thread_id: string;
  status: "awaiting_approval" | "completed" | "failed" | string;
  /** "stub" = classeur déterministe, "model" = SLM réel */
  mode: "stub" | "model";
  alert_id: string;
  triage: Triage | null;
  explanation: string | null;
  risk: Risk | null;
  proposed_action: ProposedAction | null;
  pending: Record<string, unknown> | null;
  knowledge: KnowledgeItem[];
  findings: string[];
  execution_result: Record<string, unknown> | null;
  approval: string | null;
  audit: Array<Record<string, unknown>>;
}

export interface Health {
  status: string;
  mode: "stub" | "model";
  knowledge_backend: string;
  model: string;
  auth: string;
  api_version: string;
  alerts_tracked: number;
}
