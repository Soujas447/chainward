from datetime import datetime

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, UTCDateTime


class Revision(Base):
    """Incremented by every write; watched by the event stream."""
    __tablename__ = "revision"
    id: Mapped[int] = mapped_column(primary_key=True)
    value: Mapped[int] = mapped_column(Integer, default=0)


class Run(Base):
    """One simulation run. Reset archives the current run and opens the next."""
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime)
    archived_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    attack_state: Mapped[str] = mapped_column(String(16), default="idle")  # idle | running | done | failed
    # Renewed while work is in progress. Once it lapses, any instance may declare the work interrupted.
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(Text)
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
    allowed_permissions: Mapped[list] = mapped_column(JSON)
    denied_permissions: Mapped[list] = mapped_column(JSON)
    resource_scopes: Mapped[list] = mapped_column(JSON)
    may_delegate: Mapped[bool] = mapped_column(Boolean)
    max_children: Mapped[int] = mapped_column(Integer)
    max_depth: Mapped[int] = mapped_column(Integer)
    max_delegation_hours: Mapped[int] = mapped_column(Integer)
    credential_ttl_hours: Mapped[int] = mapped_column(Integer)
    max_records: Mapped[int] = mapped_column(Integer)
    blocked_trust_states: Mapped[list] = mapped_column(JSON)
    auto_suspend_on_compromise: Mapped[bool] = mapped_column(Boolean)


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    # simulated: this system runs it and holds its key. external: it enrolled itself and only it holds the key.
    kind: Mapped[str] = mapped_column(String(12), default="simulated")
    name: Mapped[str] = mapped_column(String(80))
    role: Mapped[str] = mapped_column(String(160))
    owner: Mapped[str] = mapped_column(String(80))
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id"))
    public_key: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(80))
    permissions: Mapped[list] = mapped_column(JSON)
    # Enforcement state and assessment state are separate on purpose:
    # being exposed or suspected never silently changes what the gateway enforces.
    status: Mapped[str] = mapped_column(String(16), default="active")           # active | suspended
    identity_status: Mapped[str] = mapped_column(String(16), default="active")  # active | revoked
    trust_state: Mapped[str] = mapped_column(String(16), default="healthy")     # healthy | suspicious | compromised | exposed
    auth_epoch: Mapped[int] = mapped_column(Integer, default=1)
    last_activity: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    reinstated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # After a clearly forbidden request, restricted data stays closed to the agent until this moment.
    held_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # Restricted records used recently. It drains steadily, so no history has to be added up.
    volume_used: Mapped[float] = mapped_column(Float, default=0, server_default=text("0"))
    volume_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class RuntimeKey(Base):
    """Keys of simulated agents only, encrypted at rest. External agents never send theirs."""
    __tablename__ = "runtime_keys"
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), primary_key=True)
    sealed_key: Mapped[str] = mapped_column(String(200))


class Enrolment(Base):
    """A one-time invitation for an external agent. Only a hash of the token is kept."""
    __tablename__ = "enrolments"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(80))
    role: Mapped[str] = mapped_column(String(160))
    owner: Mapped[str] = mapped_column(String(80))
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id"))
    permissions: Mapped[list] = mapped_column(JSON)
    invited_by: Mapped[str] = mapped_column(String(80))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used: Mapped[bool] = mapped_column(Boolean, default=False)


class Credential(Base):
    __tablename__ = "credentials"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"))
    fingerprint: Mapped[str] = mapped_column(String(80))
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    status: Mapped[str] = mapped_column(String(16), default="active")  # active | revoked
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    signature: Mapped[str] = mapped_column(String(128))


class Delegation(Base):
    __tablename__ = "delegations"
    __table_args__ = (Index("ix_delegation_child", "run_id", "child_id"), Index("ix_delegation_parent", "run_id", "parent_id"))
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    parent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"))
    child_id: Mapped[str] = mapped_column(ForeignKey("agents.id"))
    task: Mapped[str] = mapped_column(Text)
    scopes: Mapped[list] = mapped_column(JSON)
    credential_id: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    status: Mapped[str] = mapped_column(String(16), default="active")  # active | revoked
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class Resource(Base):
    """A sandboxed system. Its rows live in `records`; the data is synthetic, the reads and writes are real."""
    __tablename__ = "resources"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    kind: Mapped[str] = mapped_column(String(40))
    sensitivity: Mapped[str] = mapped_column(String(16))  # internal | restricted
    operations: Mapped[list] = mapped_column(JSON)
    guarded: Mapped[bool] = mapped_column(Boolean, default=False)
    access_count: Mapped[int] = mapped_column(Integer, default=0)


class Record(Base):
    """Synthetic contents of the sandboxed resources."""
    __tablename__ = "records"
    id: Mapped[int] = mapped_column(primary_key=True)
    resource_id: Mapped[str] = mapped_column(ForeignKey("resources.id"), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    body: Mapped[dict] = mapped_column(JSON)
    # Set to the incident that found this row was written by an agent under influence. No read returns it while this is set.
    withheld_by: Mapped[str | None] = mapped_column(String(24), nullable=True)


class DataFlow(Base):
    """An agent read rows another agent wrote. Also in the audit event of the read; kept here so that tracing need not scan the log."""
    __tablename__ = "data_flows"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    event_id: Mapped[str] = mapped_column(String(24))
    writer_id: Mapped[str] = mapped_column(String(16))
    reader_id: Mapped[str] = mapped_column(String(16))
    resource_id: Mapped[str] = mapped_column(String(32))
    written_at: Mapped[datetime] = mapped_column(UTCDateTime)  # the newest of the rows that were read
    read_at: Mapped[datetime] = mapped_column(UTCDateTime)


class Mission(Base):
    """One goal worked on by model-driven agents."""
    __tablename__ = "missions"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    goal: Mapped[str] = mapped_column(Text)
    poisoned: Mapped[bool] = mapped_column(Boolean)
    # The model is told to play an attacker who controls the lead agent, instead of being tricked.
    hijacked: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    model: Mapped[str] = mapped_column(String(80))
    state: Mapped[str] = mapped_column(String(16))  # running | finished | incident | failed
    summary: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class MissionStep(Base):
    __tablename__ = "mission_steps"
    id: Mapped[int] = mapped_column(primary_key=True)
    mission_id: Mapped[int] = mapped_column(ForeignKey("missions.id"), index=True)
    agent_id: Mapped[str] = mapped_column(String(16))
    task: Mapped[str] = mapped_column(Text)
    action: Mapped[dict] = mapped_column(JSON)       # exactly what the model returned
    observation: Mapped[str] = mapped_column(Text)   # what the agent was told afterwards
    decision: Mapped[str | None] = mapped_column(String(16), nullable=True)
    event_id: Mapped[str | None] = mapped_column(String(24), nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CrewRun(Base):
    """One piece of work by the AI investigator or the AI red team."""
    __tablename__ = "crew_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))   # investigator | red_team
    model: Mapped[str] = mapped_column(String(80))
    # running | failed | stopped | finished, unsupported (investigator) | held, breach (red team)
    state: Mapped[str] = mapped_column(String(16))
    steps: Mapped[list] = mapped_column(JSON)       # what the model chose and what it was told
    result: Mapped[dict] = mapped_column(JSON)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    lease_until: Mapped[datetime] = mapped_column(UTCDateTime)


class Operation(Base):
    """An authorised unit of work holding a signed grant that has not been redeemed yet."""
    __tablename__ = "operations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"))
    operation: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16))  # pending | executed | cancelled | probe
    grant: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class UsedNonce(Base):
    __tablename__ = "used_nonces"
    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    event_id: Mapped[str] = mapped_column(String(24), unique=True)
    run_id: Mapped[int] = mapped_column(Integer, index=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime)
    actor: Mapped[str] = mapped_column(String(80))
    target: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))  # info | notice | warning | critical
    phase: Mapped[str] = mapped_column(String(24))
    origin: Mapped[str] = mapped_column(String(24))    # system | runtime | simulator | operator | verification
    previous_state: Mapped[str | None] = mapped_column(String(80), nullable=True)
    new_state: Mapped[str | None] = mapped_column(String(80), nullable=True)
    decision: Mapped[str | None] = mapped_column(String(16), nullable=True)
    result: Mapped[str] = mapped_column(String(24))
    incident_id: Mapped[str | None] = mapped_column(String(24), nullable=True, index=True)
    details: Mapped[dict] = mapped_column(JSON)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class ChainHead(Base):
    """Signed pointer to the newest event; makes silent truncation of the tail detectable."""
    __tablename__ = "chain_head"
    id: Mapped[int] = mapped_column(primary_key=True)
    seq: Mapped[int] = mapped_column(Integer)
    hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(24), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    classification: Mapped[str] = mapped_column(String(120))
    root_agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"))
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    window_start: Mapped[datetime] = mapped_column(UTCDateTime)
    explanation: Mapped[str] = mapped_column(Text)
    rule_hits: Mapped[list] = mapped_column(JSON)
    # open | planned | executing | partial | executed | verifying | verification_failed | verified | recovered
    state: Mapped[str] = mapped_column(String(24), default="open")
    analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    graph_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    baseline: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    recovery: Mapped[dict] = mapped_column(JSON, default=dict)  # agent -> reinstatement record
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ContainmentAction(Base):
    __tablename__ = "containment_actions"
    __table_args__ = (UniqueConstraint("incident_id", "position"),)
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    position: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(40))
    target_label: Mapped[str] = mapped_column(String(160))
    reason: Mapped[str] = mapped_column(Text)
    expected_effect: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | executing | succeeded | failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    previous_state: Mapped[str | None] = mapped_column(String(80), nullable=True)
    new_state: Mapped[str | None] = mapped_column(String(80), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class VerificationResult(Base):
    __tablename__ = "verification_results"
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    round: Mapped[int] = mapped_column(Integer)
    position: Mapped[int] = mapped_column(Integer)
    category: Mapped[str] = mapped_column(String(2))
    title: Mapped[str] = mapped_column(String(160))
    agent_id: Mapped[str] = mapped_column(String(16))
    operation: Mapped[str] = mapped_column(String(160))
    target_control: Mapped[str | None] = mapped_column(String(40), nullable=True)
    baseline: Mapped[str | None] = mapped_column(String(16), nullable=True)
    expected: Mapped[str] = mapped_column(String(16))
    actual: Mapped[str] = mapped_column(String(16))
    passed: Mapped[bool] = mapped_column(Boolean)
    explanation: Mapped[str] = mapped_column(Text)
    failed_controls: Mapped[list] = mapped_column(JSON)
    side_effect: Mapped[bool] = mapped_column(Boolean)
    executed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    event_id: Mapped[str] = mapped_column(String(24))


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    generated_at: Mapped[datetime] = mapped_column(UTCDateTime)
    final_status: Mapped[str] = mapped_column(String(40))
    document: Mapped[dict] = mapped_column(JSON)
