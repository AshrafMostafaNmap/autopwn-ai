import type { User } from "./api";

export const TECHNIQUES = ["discovery", "port_scan", "vuln_scan", "validation", "web", "browser", "traffic_analysis"] as const;
export const RATES = ["quiet", "balanced", "aggressive"] as const;

export interface TimeWindow {
  days: number[];
  start: string;
  end: string;
  tz: string;
}

export interface Roe {
  windows: TimeWindow[];
  allowed: string[];
  rate: string;
  validation_needs_approval: boolean;
  notes: string;
}

export interface Scope {
  in_scope: string[];
  out_of_scope: string[];
  default_criticality?: string;
  exposure?: string;
}

export interface LabDetail {
  id: string;
  name: string;
  open: boolean;
  created_by: string;
  created_at: number;
  scope: Scope;
  roe: Roe;
  members: number | Member[];
  sessions?: SignInSession[];
}

export interface Permissions {
  discovery: boolean;
  port_scan: boolean;
  vuln_scan: boolean;
  web: boolean;
  browser: boolean;
  validation: "off" | "approval" | "allowed";
  report_export: boolean;
  mcp: boolean;
  models: string[];
  token_budget: number;
}

export interface Member extends User {
  added_by: string;
  added_at: number;
  permissions: Partial<Permissions>;
  scope_slice: string[];
}

export interface SignInSession {
  session_id: string;
  user_id: string;
  lab_id: string | null;
  ip: string;
  since: number;
  last_seen: number;
}

export interface WorkspaceSummary {
  username: string;
  online: boolean;
  last_seen: number;
  paused: { by: string; at: number } | null;
  started: boolean;
  model?: string;
  mode?: string;
  turns?: number;
  busy?: boolean;
  title?: string;
  findings?: number;
  ip?: string;
}

export interface WorkspaceRow {
  username: string;
  display_name: string;
  active: boolean;
  sessions: SignInSession[];
  workspace: WorkspaceSummary | null;
}

export interface ChatMessage {
  role: "user" | "assistant" | "tool" | "system";
  content: string | null;
  name?: string | null;
  tool_calls?: { id: string; name: string; arguments: Record<string, unknown> }[];
}

export interface Approval {
  id: string;
  lab_id: string;
  requested_by: string;
  kind: string;
  status: string;
  created_at: number;
  decided_by: string | null;
  decided_at: number | null;
  what?: string;
  why?: string;
  note?: string;
  details?: Record<string, unknown>;
}

export interface Alert {
  id: number;
  lab_id: string | null;
  ts: number;
  kind: string;
  message: string;
  acknowledged: boolean;
  data: Record<string, unknown>;
}

export interface AuditEntry {
  seq: number;
  ts: number;
  actor: string;
  actor_type: string;
  lab_id: string | null;
  session_id: string | null;
  ip: string | null;
  action: string;
  result: string;
  data: Record<string, unknown>;
  hash: string;
  prev: string;
}

export interface ScanRow {
  id: string;
  lab_id: string;
  created_by: string;
  status: string;
  created_at: number;
  finished_at: number | null;
  targets: string[];
}
