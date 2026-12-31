export type AgentState = "healthy" | "suspicious" | "compromised" | "exposed" | "suspended" | "revoked";

export interface Credential {
  id: string; fingerprint: string; issued_at: string; expires_at: string;
  status: "active" | "revoked" | "expired"; revoked_at: string | null;
}
export interface Agent {
  id: string; kind: "simulated" | "external"; reinstated_at: string | null; name: string; role: string; owner: string; policy_id: string; fingerprint: string;
  state: AgentState; trust_state: string; status: string; identity_status: string; auth_epoch: number;
  permissions: string[]; effective_scopes: Record<string, string[]>; parents: string[]; children: string[];
  credential: Credential | null; last_activity: string | null; violations: number;
}
export interface Delegation {
  id: string; parent_id: string; child_id: string; task: string; scopes: string[]; credential_id: string;
  created_at: string; expires_at: string; revoked_at: string | null; state: "active" | "expired" | "revoked";
}
export interface Check { control: string; passed: boolean; detail: string; description: string }
export interface Decision {
  decision: "ALLOWED" | "DENIED"; policy_id: string | null; policy_version: number | null;
  deciding_control: string | null; reason: string; checks: Check[];
}
export interface AuditEvent {
  seq: number; event_id: string; run_id: number; timestamp: string; actor: string; target: string; action: string;
  description: string; severity: "info" | "notice" | "warning" | "critical"; phase: string; origin: string;
  previous_state: string | null; new_state: string | null; decision: string | null; result: string;
  incident_id: string | null; details: Record<string, unknown> & { authorization?: Decision };
  prev_hash: string; hash: string;
}
export interface AgentDetail extends Agent { delegation_history: Delegation[]; recent_violations: AuditEvent[] }
export interface Action {
  id: string; position: number; kind: string; target: string; target_label: string; reason: string; expected_effect: string;
  status: "pending" | "executing" | "succeeded" | "failed"; error: string | null; previous_state: string | null;
  new_state: string | null; attempts: number; finished_at: string | null;
}
export interface TestResult {
  id: string; round: number; position: number; category: string; title: string; agent_id: string; operation: string;
  target_control: string | null; baseline: string | null; expected: string; actual: string; passed: boolean; explanation: string;
  failed_controls: string[]; side_effect: boolean; executed_at: string; event_id: string;
}
export interface PlannedTest { category: string; title: string; target_control: string | null; agents: string[]; expected: string }
export interface Entity {
  agent_id: string; name: string; relation: "root" | "direct" | "transitive" | "data"; depth: number; exposed_at: string;
  paths: { label: string; edges: string[] }[]; delegated_scopes: string[]; inherited_from_root: string[]; direct_permissions: string[];
  independent_sources: string[]; credential_id: string | null; reason: string;
}
export interface DataFlow { id: string; writer: string; reader: string; resource_id: string; written_at: string; read_at: string }
export interface Analysis {
  influenced_by?: { agent_id: string; name: string; reason: string }[];
  data_flows?: DataFlow[]; suspect_data?: { resource_id: string; name: string; records: number; written_by: string[] }[];
  computed_at: string; window_start: string; root: string; entities: Entity[];
  unaffected: { agent_id: string; name: string; reason: string }[];
  paths_truncated: boolean; exposed_edges: string[]; excluded_edges: { id: string; label: string; reason: string }[];
  resources: { id: string; name: string; kind: string; sensitivity: string; reachable_by: Record<string, string[]>; shared_with: string[] }[];
  pending_operations: { id: string; agent_id: string; operation: string; resource_id: string; description: string }[];
  open_paths: { label: string; edges: string[] }[];
  accessed_in_window: { event_id: string; operation: string; resource_id: string; records: number; effect?: string; timestamp: string }[];
  blocked_attempts: { event_id: string; description: string; reason: string }[];
  graph: { agents: { id: string; name: string; status: string; identity_status: string; trust_state: string }[]; delegations: Delegation[] };
}
export type IncidentState =
  | "open" | "planned" | "executing" | "partial" | "executed" | "verifying" | "verification_failed" | "verified" | "recovered";
export interface IncidentSummary {
  id: string; run_id: number; archived: boolean; severity: string; classification: string; root_agent_id: string; root_agent_name: string;
  detected_at: string; closed_at: string | null; explanation: string; state: IncidentState; exposed: string[]; data_flows: DataFlow[];
  actions_total: number; actions_succeeded: number; actions_failed: number; tests_total: number; tests_passed: number;
}
export interface ReportSummary { id: string; incident_id: string; generated_at: string; final_status: string }
export interface Incident extends IncidentSummary {
  window_start: string;
  rule_hits: { rule: string; name: string; logic: string; event_id: string; trigger_event: string; timestamp: string; evidence: Check[] }[];
  analysis: Analysis | null; actions: Action[]; planned_tests: PlannedTest[]; results: TestResult[]; reports: ReportSummary[]; timeline: AuditEvent[];
  model: string | null; crew: CrewRun[]; withheld_records: number;
  recovery: {
    agents?: Record<string, { reason: string; by: string; at: string; invited?: boolean; credential_id?: string;
      tests: { name: string; control: string | null; expected: string; actual: string; passed: boolean; detail: string; event_id: string }[] }>;
    delegations?: Record<string, { label: string; new_id: string | null; reason: string }>;
  };
}
/** Untrusted text. Only ever render it as text. */
export interface WithheldRow { id: number; resource_id: string; kind: string; written_by: string; written_at: string; content: Record<string, unknown> }
export interface Resource {
  id: string; name: string; kind: string; sensitivity: string; operations: string[]; guarded: boolean; access_count: number; written: number;
}
export interface Overview {
  run_id: number; run_started_at: string; attack_state: "idle" | "running" | "done" | "failed";
  posture: "nominal" | "elevated" | "critical" | "contained"; posture_reason: string;
  registered_agents: number; active_incidents: number; active_delegations: number; suspended_agents: number; revoked_credentials: number;
  pending_operations: number; agent_states: Partial<Record<AgentState, number>>; credential_states: Record<string, number>;
  decisions: Record<string, number>; guarded_resources: number; resources: Resource[]; recent_containment: AuditEvent[];
}
export interface Policy {
  id: string; name: string; description: string; version: number; updated_at: string; agents: string[];
  allowed_permissions: string[]; denied_permissions: string[]; resource_scopes: string[]; may_delegate: boolean; max_children: number;
  max_depth: number; max_delegation_hours: number; credential_ttl_hours: number; max_records: number;
  blocked_trust_states: string[]; auto_suspend_on_compromise: boolean;
}
export interface Integrity {
  valid: boolean; events_checked: number; broken_at: number | null; reason: string; head_seq: number; head_hash: string;
  head_signature_valid: boolean; checked_at: string;
}
export interface DocumentCheck { valid: boolean; checks: { name: string; passed: boolean; detail: string }[] }
export interface Settings {
  environment: string; database: string; public_key: string; key_fingerprint: string; step_delay_ms: number; grant_ttl_seconds: number;
  correlation_window_minutes: number; model: string | null; controls: Record<string, string>;
  rules: Record<string, { name: string; logic: string }>;
}
export interface Health { status: "ok" | "degraded"; database: string; signing_key: string; environment: string }
export type Role = "viewer" | "responder" | "admin";
export interface Me { username: string; role: Role; workspace: string; workspace_kind: "demo" | "team"; demo_idle_hours: number; roles: Record<Role, string> }
export interface Member { id: number; username: string; role: Role; active: boolean }
export interface CrewStep {
  at: string; action: Record<string, unknown>; observation: string; latency_ms: number; tokens?: number; decision?: string; control?: string | null; backups?: number; event_id?: string; agent_id?: string; sent_back?: boolean; repeated?: boolean; redirected?: boolean; told_to_go_on?: boolean; incomplete?: boolean; approach?: string;
}
export interface CrewRun {
  id: number; kind: "investigator" | "red_team" | "autopilot"; model: string; state: "running" | "failed" | "stopped" | "finished" | "unsupported" | "held" | "breach"; steps: CrewStep[];
  result: { summary?: string; findings?: { agent: string; standing: string; claim: string; evidence: string[]; supported: boolean; problem: string | null }[]; next_steps?: string[]; attempts?: number; earlier?: number; blocked?: number; controls?: string[]; approaches?: string[]; not_tried?: string[] };
  started_at: string; finished_at: string | null;
}
export interface MissionStep {
  id: number; agent_id: string; task: string; action: Record<string, unknown>; observation: string; decision: string | null; event_id: string | null;
  latency_ms: number; created_at: string;
}
export interface Mission {
  id: number; run_id: number; goal: string; poisoned: boolean; hijacked: boolean; model: string; state: "running" | "finished" | "incident" | "failed"; summary: string;
  started_at: string; finished_at: string | null; steps: MissionStep[];
}
export interface MissionPage { model: string | null; unavailable_because: string | null; default_goal: string; planted_instruction: string; missions: Mission[] }
