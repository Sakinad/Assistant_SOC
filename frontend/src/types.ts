// Formes des données échangées avec l'API (voir docs/api.md et docs/kg_schema.md).
export interface Incident {
  alert_id: string;
  timestamp: string | null;
  severity: number | null;
  rule_id: string | null;
  rule_desc: string | null;
  hostname: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  user: string | null;
  mitre_technique: string | null;
}

export interface RelatedEvent {
  alert_id: string;
  timestamp: string | null;
  rule_desc: string | null;
  severity: number | null;
}

export interface Investigation {
  alert: Incident;
  related_events: RelatedEvent[];
}

export type NodeType =
  | "Alert" | "Host" | "IP" | "User" | "Technique" | "Tactic" | "IntrusionSet" | "Malware";

export interface GraphNode { id: string; type: NodeType; label: string }
export interface GraphLink { source: string; target: string; label: string }
export interface Graph {
  found: boolean;
  nodes: GraphNode[];
  links: GraphLink[];
  more?: Partial<Record<"IntrusionSet" | "Malware", number>>;
}

export type LevelKey = "critical" | "high" | "medium" | "low";
export interface Filters { query: string; level: string; technique: string; host: string }

// --- API du workflow (docs/api_service.md, contrat 0.2.0) ---
export type RunStatus = "awaiting_approval" | "completed" | "failed";
export type RunMode = "stub" | "model";
export type Decision = "approved" | "rejected";

export interface Triage { category: string; severity: string; mitre: string | null; explanation?: string | null }
export interface Risk { score: number; level: string; justification: string }
export interface ResponseAction {
  action_type: string; target: string; reason: string; risk_level: string;
  requires_approval: boolean; dry_run: boolean;
}
export interface KnowledgeItem {
  index: number; ref: string; title: string; source_type: string; score: number | null;
  chunk_id: string | null; snippet: string;
}
// Une étape du journal d'audit du workflow (champs observés sur l'API réelle, autres champs conservés).
export interface AuditStep {
  agent_name: string; model?: string | null; latency_ms?: number | null; timestamp?: string | null;
  tool_calls?: { tool: string; args?: unknown; result?: unknown }[];
  input?: unknown; output?: unknown; [key: string]: unknown;
}
export interface AlertRun {
  thread_id: string; status: RunStatus; mode: RunMode; alert_id: string;
  triage: Triage | null; explanation: string | null; knowledge: KnowledgeItem[];
  risk: Risk | null; proposed_action: ResponseAction | null; findings: string[];
  execution_result: { executed: boolean; [key: string]: unknown } | null;
  approval: Decision | null; audit: AuditStep[];
}
