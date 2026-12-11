"""SQLAlchemy ORM models for cyber_defense.db.

Schema (9 tables): assets, users, security_events, incidents, agent_analysis,
policy_decisions, response_playbooks, approval_requests, audit_logs.

Every generated/stored row is synthetic. The database models a fictional
bank ("SentinelBank"); no real banking data is used anywhere.
"""
from __future__ import annotations

import datetime as dt
import enum

from sqlalchemy import (
    JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer,
    String, Text, UniqueConstraint, create_engine, text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from backend.config import get_settings

settings = get_settings()


class Base(DeclarativeBase):
    pass


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ── Enums ────────────────────────────────────────────────────────────────────
class NetworkZone(str, enum.Enum):
    DMZ = "DMZ"
    INTERNAL = "INTERNAL"
    CORE = "CORE"
    MANAGEMENT = "MANAGEMENT"
    EXTERNAL = "EXTERNAL"


class AssetCriticality(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AttackCategory(str, enum.Enum):
    NORMAL = "NORMAL"
    FAILED_LOGIN = "FAILED_LOGIN"
    BRUTE_FORCE = "BRUTE_FORCE"
    PORT_SCAN = "PORT_SCAN"
    DOS = "DOS"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    SUSPICIOUS_PROCESS = "SUSPICIOUS_PROCESS"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"


class Severity(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentStatus(str, enum.Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class AgentRole(str, enum.Enum):
    DETECTIVE = "DETECTIVE"
    LAWYER = "LAWYER"
    SCRIBE = "SCRIBE"


class ComplianceDecision(str, enum.Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ApprovalStatus(str, enum.Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class ExecutionStatus(str, enum.Enum):
    PROPOSED = "PROPOSED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    SIMULATED = "SIMULATED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


# ── assets ───────────────────────────────────────────────────────────────────
class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, nullable=False)
    asset_type: Mapped[str] = mapped_column(String(50), nullable=False)
    network_zone: Mapped[str] = mapped_column(String(20), nullable=False)
    criticality: Mapped[str] = mapped_column(String(20), nullable=False)
    department: Mapped[str] = mapped_column(String(100), nullable=False)
    os_platform: Mapped[str] = mapped_column(String(80), default="Linux")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    events_dest: Mapped[list["SecurityEvent"]] = relationship(
        back_populates="dest_asset", foreign_keys="SecurityEvent.dest_asset_id")
    events_src: Mapped[list["SecurityEvent"]] = relationship(
        back_populates="src_asset", foreign_keys="SecurityEvent.src_asset_id")


# ── users ───────────────────────────────────────────────────────────────────
class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    email: Mapped[str | None] = mapped_column(String(150))
    department: Mapped[str] = mapped_column(String(100), nullable=False)
    role: Mapped[str] = mapped_column(String(50), default="employee")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    is_service_account: Mapped[bool] = mapped_column(Boolean, default=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    events: Mapped[list["SecurityEvent"]] = relationship(back_populates="user")


# ── security_events ──────────────────────────────────────────────────────────
class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_se_ts", "timestamp"),
        Index("ix_se_category", "attack_category"),
        Index("ix_se_username", "username"),
        Index("ix_se_split", "dataset_split"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    timestamp: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(10), nullable=False)
    src_hostname: Mapped[str] = mapped_column(String(100), nullable=False)
    dst_hostname: Mapped[str] = mapped_column(String(100), nullable=False)
    username: Mapped[str] = mapped_column(String(100), nullable=False)
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    auth_status: Mapped[str] = mapped_column(String(20), default="N/A")
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    request_count: Mapped[int] = mapped_column(Integer, default=1)
    data_transferred_mb: Mapped[float] = mapped_column(Float, default=0.0)
    process_name: Mapped[str | None] = mapped_column(String(120))
    process_cmdline: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    attack_category: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    is_attack: Mapped[bool] = mapped_column(Boolean, nullable=False)  # ground truth
    scenario_id: Mapped[str | None] = mapped_column(String(40), index=True)
    dataset_split: Mapped[str | None] = mapped_column(String(10))  # train/val/test
    anomaly_score: Mapped[float | None] = mapped_column(Float)
    is_anomalous: Mapped[bool | None] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    # FKs resolved by hostname/IP at ingestion time
    src_asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"))
    dest_asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))

    src_asset: Mapped[Asset | None] = relationship(back_populates="events_src", foreign_keys=[src_asset_id])
    dest_asset: Mapped[Asset | None] = relationship(back_populates="events_dest", foreign_keys=[dest_asset_id])
    user: Mapped[User | None] = relationship(back_populates="events", foreign_keys=[user_id])


# ── incidents ───────────────────────────────────────────────────────────────
class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_inc_status", "status"), Index("ix_inc_sev", "severity"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_uid: Mapped[str] = mapped_column(String(30), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    detected_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    attack_category: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default=IncidentStatus.OPEN.value)
    scenario_id: Mapped[str | None] = mapped_column(String(40))
    event_ids: Mapped[list] = mapped_column(JSON, default=list)  # linked SecurityEvent ids
    affected_assets: Mapped[list] = mapped_column(JSON, default=list)
    affected_users: Mapped[list] = mapped_column(JSON, default=list)
    summary: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    analyses: Mapped[list["AgentAnalysis"]] = relationship(back_populates="incident")
    policy_decisions: Mapped[list["PolicyDecision"]] = relationship(back_populates="incident")
    playbooks: Mapped[list["ResponsePlaybook"]] = relationship(back_populates="incident")
    approvals: Mapped[list["ApprovalRequest"]] = relationship(back_populates="incident")


# ── agent_analysis ──────────────────────────────────────────────────────────
class AgentAnalysis(Base):
    __tablename__ = "agent_analysis"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    agent_role: Mapped[str] = mapped_column(String(20), nullable=False)
    input_summary: Mapped[str | None] = mapped_column(Text)
    output_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    model_name: Mapped[str | None] = mapped_column(String(80))
    confidence: Mapped[float | None] = mapped_column(Float)
    severity_assessment: Mapped[str | None] = mapped_column(String(20))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped[Incident] = relationship(back_populates="analyses")


# ── policy_decisions ────────────────────────────────────────────────────────
class PolicyDecision(Base):
    __tablename__ = "policy_decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    proposed_action: Mapped[str] = mapped_column(Text, nullable=False)
    decision: Mapped[str] = mapped_column(String(20), nullable=False)  # ALLOW/DENY/REQUIRE_APPROVAL
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    relevant_policy: Mapped[str | None] = mapped_column(String(200))
    retrieved_references: Mapped[list] = mapped_column(JSON, default=list)
    risk_level: Mapped[str] = mapped_column(String(20), default="MEDIUM")
    evidence_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped[Incident] = relationship(back_populates="policy_decisions")


# ── response_playbooks ──────────────────────────────────────────────────────
class ResponsePlaybook(Base):
    __tablename__ = "response_playbooks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    playbook_uid: Mapped[str] = mapped_column(String(30), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    phases: Mapped[list] = mapped_column(JSON, default=list)  # containment/investigation/recovery/prevention
    steps: Mapped[list] = mapped_column(JSON, default=list)
    report_markdown: Mapped[str | None] = mapped_column(Text)
    pdf_path: Mapped[str | None] = mapped_column(String(300))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped[Incident] = relationship(back_populates="playbooks")


# ── approval_requests ───────────────────────────────────────────────────────
class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    action_id: Mapped[str] = mapped_column(String(30), unique=True, nullable=False)
    action_type: Mapped[str] = mapped_column(String(60), nullable=False)  # e.g. BLOCK_IP, ISOLATE_HOST
    target: Mapped[str] = mapped_column(String(100), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default=ApprovalStatus.PENDING.value)
    requested_by: Mapped[str] = mapped_column(String(50), default="system")
    decided_by: Mapped[str | None] = mapped_column(String(100))
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    execution_status: Mapped[str] = mapped_column(String(30), default=ExecutionStatus.PROPOSED.value)
    execution_result: Mapped[dict | None] = mapped_column(JSON)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped[Incident] = relationship(back_populates="approvals")


# ── audit_logs ──────────────────────────────────────────────────────────────
class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_ts", "created_at"), Index("ix_audit_actor", "actor"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(60), nullable=False)  # system|detective|lawyer|scribe|human:<name>
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(40), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    outcome: Mapped[str] = mapped_column(String(20), default="SUCCESS")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


# ── pipeline_runs (autonomous engine) ───────────────────────────────────────
class PipelineRun(Base):
    """One autonomous processing cycle over a batch of incoming requests."""
    __tablename__ = "pipeline_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_uid: Mapped[str] = mapped_column(String(30), unique=True, nullable=False)
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="RUNNING")  # RUNNING/COMPLETE/IDLE
    n_events: Mapped[int] = mapped_column(Integer, default=0)
    n_anomalies: Mapped[int] = mapped_column(Integer, default=0)
    n_incidents: Mapped[int] = mapped_column(Integer, default=0)
    incident_uids: Mapped[list] = mapped_column(JSON, default=list)
    summary: Mapped[dict | None] = mapped_column(JSON)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    steps: Mapped[list["PipelineStep"]] = relationship(
        back_populates="run", cascade="all, delete-orphan")


class PipelineStep(Base):
    """One agent/engine stage inside a run, with its output."""
    __tablename__ = "pipeline_steps"
    __table_args__ = (Index("ix_pstep_run", "run_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("pipeline_runs.id"), nullable=False)
    step_order: Mapped[int] = mapped_column(Integer, default=0)
    agent: Mapped[str] = mapped_column(String(30), nullable=False)  # engine/detective/lawyer/scribe/approval
    stage: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="DONE")
    output: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    run: Mapped[PipelineRun] = relationship(back_populates="steps")
