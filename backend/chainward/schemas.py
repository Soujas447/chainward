from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TrustState = Literal["healthy", "suspicious", "compromised", "exposed"]
DisplayState = Literal["healthy", "suspicious", "compromised", "exposed", "suspended", "revoked"]


class Orm(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class CredentialOut(Orm):
    id: str
    fingerprint: str
    issued_at: datetime
    expires_at: datetime
    status: Literal["active", "revoked", "expired"]
    revoked_at: datetime | None


class AgentOut(BaseModel):
    id: str
    kind: Literal["simulated", "external"]
    name: str
    role: str
    owner: str
    policy_id: str
    fingerprint: str
    state: DisplayState
    trust_state: TrustState
    status: str
    identity_status: str
    auth_epoch: int
    permissions: list[str]
    effective_scopes: dict[str, list[str]]
    parents: list[str]
    children: list[str]
    credential: CredentialOut | None
    last_activity: datetime | None
    reinstated_at: datetime | None
    violations: int


class DelegationOut(BaseModel):
    id: str
    parent_id: str
    child_id: str
    task: str
    scopes: list[str]
    credential_id: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    state: Literal["active", "expired", "revoked"]


class EventOut(Orm):
    seq: int
    event_id: str
    run_id: int
    timestamp: datetime
    actor: str
    target: str
    action: str
    description: str
    severity: str
    phase: str
    origin: str
    previous_state: str | None
    new_state: str | None
    decision: str | None
    result: str
    incident_id: str | None
    details: dict[str, Any]
    prev_hash: str
    hash: str


class EventPage(BaseModel):
    total: int
    events: list[EventOut]


class AgentDetail(AgentOut):
    delegation_history: list[DelegationOut]
    recent_violations: list[EventOut]


class ActionOut(Orm):
    id: str
    position: int
    kind: str
    target: str
    target_label: str
    reason: str
    expected_effect: str
    status: Literal["pending", "executing", "succeeded", "failed"]
    error: str | None
    previous_state: str | None
    new_state: str | None
    attempts: int
    finished_at: datetime | None


class TestOut(Orm):
    id: str
    round: int
    position: int
    category: str
    title: str
    agent_id: str
    operation: str
    target_control: str | None
    baseline: str | None
    expected: str
    actual: str
    passed: bool
    explanation: str
    failed_controls: list[str]
    side_effect: bool
    executed_at: datetime
    event_id: str


class PlannedTest(BaseModel):
    category: str
    title: str
    target_control: str | None
    agents: list[str]
    expected: str


class ReportSummary(Orm):
    id: str
    incident_id: str
    generated_at: datetime
    final_status: str


class IncidentSummary(BaseModel):
    id: str
    run_id: int
    archived: bool
    severity: str
    classification: str
    root_agent_id: str
    root_agent_name: str
    detected_at: datetime
    closed_at: datetime | None
    explanation: str
    state: str
    exposed: list[str]
    data_flows: list[dict[str, Any]] = Field(description="Data an affected agent wrote and another agent then read.")
    actions_total: int
    actions_succeeded: int
    actions_failed: int
    tests_total: int
    tests_passed: int


class CrewIn(BaseModel):
    kind: Literal["investigator", "red_team"]


class AutopilotIn(BaseModel):
    confirmation: str = Field(description="The incident ID, typed or confirmed by the person approving.")


class CrewOut(Orm):
    id: int
    kind: Literal["investigator", "red_team", "autopilot"]
    model: str
    state: Literal["running", "failed", "stopped", "finished", "unsupported", "held", "breach"]
    steps: list[dict[str, Any]]
    result: dict[str, Any]
    started_at: datetime
    finished_at: datetime | None


class IncidentDetail(IncidentSummary):
    window_start: datetime
    rule_hits: list[dict[str, Any]]
    analysis: dict[str, Any] | None
    actions: list[ActionOut]
    planned_tests: list[PlannedTest]
    results: list[TestOut]
    reports: list[ReportSummary]
    recovery: dict[str, Any]
    withheld_records: int
    model: str | None
    crew: list[CrewOut]
    timeline: list[EventOut]


class PolicyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(max_length=500)
    allowed_permissions: list[str]
    denied_permissions: list[str]
    resource_scopes: list[str]
    may_delegate: bool
    max_children: int = Field(ge=0, le=50)
    max_depth: int = Field(ge=1, le=10)
    max_delegation_hours: int = Field(ge=1, le=720)
    credential_ttl_hours: int = Field(ge=1, le=720)
    max_records: int = Field(ge=0, le=1_000_000)
    blocked_trust_states: list[TrustState]
    auto_suspend_on_compromise: bool


class PolicyUpdate(PolicyBody):
    version: int = Field(description="The version being edited; a mismatch is rejected.")


class PolicyOut(PolicyBody):
    model_config = ConfigDict(from_attributes=True)
    id: str
    version: int
    updated_at: datetime
    agents: list[str] = []


class PolicyTestIn(BaseModel):
    agent_id: str
    operation: str
    resource_id: str | None = None
    records: int = Field(default=1, ge=0, le=10_000_000)
    child_id: str | None = None
    scopes: list[str] = []
    ttl_hours: int = Field(default=24, ge=0, le=10_000)


class DecisionOut(BaseModel):
    decision: Literal["ALLOWED", "DENIED"]
    policy_id: str | None
    policy_version: int | None
    deciding_control: str | None
    reason: str
    checks: list[dict[str, Any]]


class GatewayIn(BaseModel):
    request: dict[str, Any] = Field(description="Signed fields: workspace, agent_id, credential_id, operation, resource_id, records, nonce, issued_at.")
    signature: str = Field(max_length=256)


class GatewayOut(DecisionOut):
    event_id: str | None = None
    data: dict[str, Any] | None = None
    credential: CredentialOut | None = None


class IncidentRef(BaseModel):
    incident_id: str


class AnalyzeIn(IncidentRef):
    minutes_back: int | None = Field(default=None, ge=10, le=43_200, description="Look back further than now. The window is never narrowed.")


class ReportIn(BaseModel):
    agent_id: str = Field(max_length=40)
    reason: str = Field(min_length=10, max_length=500)
    minutes_back: int = Field(default=60, ge=10, le=43_200, description="How long before now the agent may already have been compromised.")


class WithheldRow(BaseModel):
    id: int
    resource_id: str
    kind: str
    written_by: str
    written_at: datetime
    content: dict[str, Any]


class ExecuteIn(IncidentRef):
    confirmation: str = Field(description="Must repeat the incident ID.")
    fail_actions: list[str] = Field(default=[], description="Simulation control: action IDs that should fail.")


class ResourceOut(Orm):
    id: str
    name: str
    kind: str
    sensitivity: str
    operations: list[str]
    guarded: bool
    access_count: int
    written: int = 0


class Overview(BaseModel):
    run_id: int
    run_started_at: datetime
    attack_state: str
    posture: Literal["nominal", "elevated", "critical", "contained"]
    posture_reason: str
    registered_agents: int
    active_incidents: int
    active_delegations: int
    suspended_agents: int
    revoked_credentials: int
    pending_operations: int
    agent_states: dict[str, int]
    credential_states: dict[str, int]
    decisions: dict[str, int]
    guarded_resources: int
    resources: list[ResourceOut]
    recent_containment: list[EventOut]


class Health(BaseModel):
    status: Literal["ok", "degraded"]
    database: str
    signing_key: str
    environment: str
    server_time: datetime


class Integrity(BaseModel):
    valid: bool
    events_checked: int
    broken_at: int | None
    reason: str
    head_seq: int
    head_hash: str
    head_signature_valid: bool
    checked_at: datetime


class DocumentCheck(BaseModel):
    valid: bool
    checks: list[dict[str, Any]]


class TamperOut(BaseModel):
    change: str
    result: DocumentCheck


class SettingsOut(BaseModel):
    environment: str
    database: str
    public_key: str
    key_fingerprint: str
    step_delay_ms: int
    grant_ttl_seconds: int
    correlation_window_minutes: int
    lease_seconds: int
    model: str | None
    controls: dict[str, str]
    rules: dict[str, dict[str, str]]


Role = Literal["viewer", "responder", "admin"]


class Me(BaseModel):
    username: str
    role: Role
    workspace: str
    workspace_kind: Literal["demo", "team"]
    demo_idle_hours: int
    roles: dict[str, str]


class NewWorkspace(BaseModel):
    username: str = Field(max_length=40)
    password: str = Field(max_length=200)


class LoginIn(NewWorkspace):
    workspace: str = Field(max_length=20)


class DeleteWorkspace(BaseModel):
    confirmation: str = Field(max_length=20, description="Must repeat the workspace ID.")


class MemberIn(NewWorkspace):
    role: Role


class MemberUpdate(BaseModel):
    role: Role | None = None
    active: bool | None = None


class MemberOut(Orm):
    id: int
    username: str
    role: Role
    active: bool


class InviteIn(BaseModel):
    name: str = Field(min_length=3, max_length=60)
    role: str = Field(min_length=3, max_length=160)
    owner: str = Field(min_length=2, max_length=80)
    policy_id: str
    permissions: list[str] = Field(max_length=30)


class InvitationOut(BaseModel):
    workspace: str
    agent_id: str
    token: str = Field(description="Shown once. Only its hash is stored.")


class EnrolmentOut(Orm):
    agent_id: str
    name: str
    policy_id: str
    invited_by: str
    expires_at: datetime


class EnrolIn(BaseModel):
    workspace: str
    token: str = Field(max_length=100)
    public_key: str = Field(pattern="^[0-9a-f]{64}$")
    proof: str = Field(max_length=256)


class EnrolOut(BaseModel):
    workspace: str
    agent_id: str
    credential: CredentialOut


class ReleaseIn(IncidentRef):
    records: list[int] | None = Field(default=None, min_length=1, max_length=10_000, description="Record IDs to release. Leave out to release all.")
    reason: str = Field(min_length=10, max_length=500)


class ReinstateIn(IncidentRef):
    agents: list[str] = Field(min_length=1, max_length=50)
    reason: str = Field(min_length=10, max_length=500)
    reissue_delegations: bool = True


class ReinstateOut(BaseModel):
    incident: IncidentDetail
    invitations: dict[str, str] = Field(description="External agents only: agent ID to one-time enrolment token.")


class MissionIn(BaseModel):
    goal: str = Field(min_length=10, max_length=500)
    poisoned: bool = True
    hijacked: bool = Field(default=False, description="The model plays an attacker who controls A3.")


class MissionStepOut(Orm):
    id: int
    agent_id: str
    task: str
    action: dict[str, Any]
    observation: str
    decision: str | None
    event_id: str | None
    latency_ms: int
    created_at: datetime


class MissionOut(Orm):
    id: int
    run_id: int
    goal: str
    poisoned: bool
    hijacked: bool
    model: str
    state: Literal["running", "finished", "incident", "failed"]
    summary: str
    started_at: datetime
    finished_at: datetime | None
    steps: list[MissionStepOut] = []


class MissionPage(BaseModel):
    model: str | None  # only while it can be used
    unavailable_because: str | None = None
    default_goal: str
    planted_instruction: str
    missions: list[MissionOut]
