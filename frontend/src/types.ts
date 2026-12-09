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
