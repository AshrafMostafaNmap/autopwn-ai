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
  my_role?: "admin" | "owner" | "supervisor" | "viewer" | null;
  staff?: StaffEntry[];
}

export interface StaffEntry extends User {
  lab_role: "owner" | "supervisor" | "viewer";
  added_by: string;
  added_at: number;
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

// ── findings (T8.3, T8.4) ─────────────────────────────────────────────
export type Remediation = "open" | "in_progress" | "fixed" | "reopened";

/** Allowed manual moves; a retest moves fixed ↔ reopened by itself. */
export const REMEDIATION_STEPS: Record<Remediation, Remediation[]> = {
  open: ["in_progress", "fixed"],
  in_progress: ["open", "fixed"],
  fixed: ["reopened"],
  reopened: ["in_progress", "fixed"],
};

export const FINDING_STATUSES = ["detected", "confirmed", "unconfirmed", "inconclusive"] as const;

export interface FindingRow {
  id: number;
  lab_id: string;
  owner: string;
  finding_id: string;
  source: "scan" | "agent";
  scan_id: string | null;
  title: string;
  address: string;
  port: number | null;
  status: string;
  severity: string;
  cvss: number;
  risk_score: number | null;
  remediation_status: Remediation;
  signed_off_by: string | null;
  signed_off_at: number | null;
  created_at: number;
  updated_at: number;
  cve: string[];
  url: string | null;
  evidence_count: number;
}

export interface EvidenceRef {
  id: string;
  sha256: string;
  kind: string;
  path: string;
  source: string;
  stage: string;
  size: number;
  note: string;
  created_at: number;
  verified?: boolean;
}

export interface FindingEvent {
  id: number;
  ts: number;
  actor: string;
  kind: string;
  data: Record<string, unknown>;
}

export interface FindingData {
  description?: string;
  owasp?: string;
  cwe?: string;
  cpe?: string;
  safe_poc?: string;
  remediation?: string;
  detection_guidance?: string;
  confidence?: number;
  sources?: string[];
  fingerprint?: string;
  severity?: { cvss_score: number; cvss_vector: string; rating: string };
  target?: { host: string; url?: string };
  evidence?: { request?: string; response?: string; steps?: string[] };
  validation?: { method?: string; note?: string; outcome?: string; approved_by?: string; at?: number; recipe?: Record<string, unknown>; retests?: { at: number; verdict: string; note: string }[] };
  risk?: { score?: number; band?: string; criticality?: string; exposure?: string };
}

export interface FindingDetail extends FindingRow {
  finding: FindingData;
  evidence: EvidenceRef[];
  history: FindingEvent[];
}

export interface FindingList {
  total: number;
  items: FindingRow[];
}

export interface FindingStats {
  total: number;
  severity: Record<string, number>;
  status: Record<string, number>;
  remediation: Record<string, number>;
  signed_off: number;
  assets: { address: string; findings: number; worst: string; confirmed: number }[];
  owners: Record<string, number>;
}

// ── reports (T8.5) ────────────────────────────────────────────────────
export interface Aggregates {
  total: number;
  matrix: ({ severity: string } & Record<string, number | string>)[];
  students: { owner: string; findings: number; confirmed: number; critical_high: number; signed_off: number; fixed: number; assets: number; mean_cvss: number | null; max_cvss: number | null }[];
  assets: { address: string; findings: number; distinct: number; students: number; confirmed: number; max_cvss: number | null; worst: string }[];
  remediation: Record<string, number>;
  fix_rate: number | null;
}
