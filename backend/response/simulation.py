"""Safe incident response: approval workflow + simulation-only execution.

There is NO real action layer. Every executed action writes a simulated
result (fake firewall API response, etc.) and an audit log row. Actions
with compliance decision REQUIRE_APPROVAL cannot execute until a human
approves; DENY never executes.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database.models import (
    ApprovalRequest, AuditLog, ExecutionStatus, Incident,
    PolicyDecision,
)

log = logging.getLogger(__name__)

SIMULATION_BANNER = "SIMULATION ONLY - no real infrastructure action performed"


def propose_action(db: Session, incident: Incident, action_type: str,
                   target: str, justification: str,
                   compliance: PolicyDecision | None = None) -> ApprovalRequest:
    """Create an approval request for a proposed action.

    If the compliance decision is REQUIRE_APPROVAL (or missing) the request
    stays PENDING for a human. If ALLOW, it is immediately simulated.
    If DENY, it is created as REJECTED/never executed.
    """
    action_id = f"ACT-{uuid.uuid4().hex[:10]}"
    ar = ApprovalRequest(
        incident_id=incident.id, action_id=action_id,
        action_type=action_type, target=target,
        justification=justification, requested_by="system",
    )
    if compliance is None:
        compliance = db.execute(
            select(PolicyDecision)
            .where(PolicyDecision.incident_id == incident.id)
            .order_by(PolicyDecision.created_at.desc())
        ).scalars().first()

    if compliance and compliance.decision == "DENY":
        ar.status = "REJECTED"
        ar.decided_by = "compliance-agent"
        ar.decided_at = dt.datetime.now(dt.timezone.utc)
        ar.execution_status = ExecutionStatus.CANCELLED.value
        db.add(ar)
        db.add(AuditLog(
            actor="lawyer", action="PROPOSE_ACTION_DENIED",
            entity_type="approval_request", entity_id=action_id,
            details={"action": action_type, "target": target,
                      "reason": compliance.reason[:200]},
            outcome="DENIED"))
    elif compliance and compliance.decision == "ALLOW":
        ar.status = "APPROVED"  # pre-approved by policy
        ar.decided_by = "compliance-agent(policy ALLOW)"
        ar.decided_at = dt.datetime.now(dt.timezone.utc)
        db.add(ar)
        db.flush()
        _simulate(db, ar)
    else:
        ar.execution_status = ExecutionStatus.AWAITING_APPROVAL.value
        db.add(ar)
        db.add(AuditLog(
            actor="system", action="PROPOSE_ACTION_AWAITING_APPROVAL",
            entity_type="approval_request", entity_id=action_id,
            details={"action": action_type, "target": target,
                      "justification": justification}))
    db.commit()
    return ar


def decide(db: Session, action_id: str, approve: bool,
           decided_by: str = "soc-lead") -> ApprovalRequest | None:
    """Human decision on a pending approval request."""
    ar = db.execute(
        select(ApprovalRequest)
        .where(ApprovalRequest.action_id == action_id)
    ).scalars().one_or_none()
    if ar is None or ar.status != "PENDING":
        return ar
    ar.status = "APPROVED" if approve else "REJECTED"
    ar.decided_by = decided_by
    ar.decided_at = dt.datetime.now(dt.timezone.utc)
    db.add(AuditLog(
        actor=f"human:{decided_by}",
        action="APPROVAL_DECISION",
        entity_type="approval_request", entity_id=ar.action_id,
        details={"decision": ar.status, "action_type": ar.action_type,
                  "target": ar.target}))
    if approve:
        _simulate(db, ar)
    else:
        ar.execution_status = ExecutionStatus.CANCELLED.value
    db.commit()
    return ar


def _simulate(db: Session, ar: ApprovalRequest) -> dict:
    """Record a simulated action result. NO real infrastructure is touched."""
    now = dt.datetime.now(dt.timezone.utc)
    result = {
        "mode": "simulation",
        "banner": SIMULATION_BANNER,
        "action_type": ar.action_type,
        "target": ar.target,
        "simulated_at": now.isoformat(),
        "simulated_device": _device_for(ar.action_type),
        "simulated_result": "applied" if True else "failed",
        "rollback_note": "simulated actions leave no persistent state",
    }
    ar.execution_status = ExecutionStatus.SIMULATED.value
    ar.execution_result = result
    db.add(AuditLog(
        actor="system", action="SIMULATED_RESPONSE_EXECUTED",
        entity_type="approval_request", entity_id=ar.action_id,
        details=result))
    return result


def _device_for(action_type: str) -> str:
    return {
        "BLOCK_IP": "perimeter-firewall (simulated)",
        "RATE_LIMIT": "load-balancer (simulated)",
        "DISABLE_ACCOUNT": "identity-provider (simulated)",
        "RESET_CREDENTIALS": "identity-provider (simulated)",
        "ISOLATE_HOST": "network-switch port disable (simulated)",
        "PRESERVE_EVIDENCE": "forensics vault (simulated)",
        "ESCALATE": "on-call pager (simulated)",
    }.get(action_type, "generic simulated device")
