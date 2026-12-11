"""End-to-end pipeline: incidents -> Detective -> Lawyer -> Scribe ->
approval -> simulated response -> audit log.

Usage:
    python -m scripts.run_pipeline [--max-incidents 3]
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select

from backend.agents.lawyer_agent import evaluate_and_store
from backend.agents.scribe_agent import generate_and_store
from backend.database.db import session_scope
from backend.database.models import (
    ApprovalRequest, AuditLog, Incident, PolicyDecision,
)
from backend.response.simulation import propose_action, decide
from backend.rag.policy_retriever import PolicyRetriever

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")


def run_incident(db, incident: Incident, retriever: PolicyRetriever) -> dict:
    log = logging.getLogger("pipeline")
    log.info("=== %s (%s / %s)", incident.incident_uid,
             incident.attack_category, incident.severity)

    # 1. Detective output was stored at incident build time; fetch its
    #    recommendations to drive proposed actions.
    from backend.database.models import AgentAnalysis
    det = db.execute(
        select(AgentAnalysis)
        .where(AgentAnalysis.incident_id == incident.id,
               AgentAnalysis.agent_role == "DETECTIVE")
        .order_by(AgentAnalysis.created_at.desc())
    ).scalars().first()
    recs = det.output_json.get("recommendations", []) if det else []

    # 2. Compliance evaluation for each recommended action (idempotent:
    #    skip (action,target) pairs already proposed for this incident)
    existing = db.execute(
        select(ApprovalRequest.action_type, ApprovalRequest.target)
        .where(ApprovalRequest.incident_id == incident.id)
    ).all()
    existing_pairs = {(r[0], r[1]) for r in existing}
    decisions = {}
    targets = {"BLOCK_IP": _src_ip(db, incident), "DISABLE_ACCOUNT": _first_user(incident),
               "ISOLATE_HOST": _first_asset(incident), "RATE_LIMIT": _src_ip(db, incident),
               "PRESERVE_EVIDENCE": _first_asset(incident),
               "RESET_CREDENTIALS": _first_user(incident),
               "ESCALATE": "soc-lead"}
    for rec in recs:
        at = rec["action"]
        tgt = targets.get(at) or "unknown"
        if tgt == "unknown" or (at, tgt) in existing_pairs:
            continue
        pd = evaluate_and_store(db, incident, at, tgt, rec.get("note", ""), retriever)
        decisions[at] = pd

    # 3. Scribe: report + playbook
    pb = generate_and_store(db, incident)
    print(f"  playbook {pb.playbook_uid} -> {pb.pdf_path}")

    # 4. Proposed actions through the approval/simulation gate
    actions = []
    for at, pd in decisions.items():
        ar = propose_action(db, incident, at, targets.get(at, "?"),
                            pd.proposed_action, compliance=pd)
        actions.append({"action": at, "decision": pd.decision,
                        "approval": ar.status, "execution": ar.execution_status})
    # 5. human decision on the first pending request (demo of the gate)
    pending = db.execute(
        select(ApprovalRequest)
        .where(ApprovalRequest.incident_id == incident.id,
               ApprovalRequest.status == "PENDING")
    ).scalars().all()
    if pending:
        ar = decide(db, pending[0].action_id, approve=True, decided_by="soc-lead")
        print(f"  human approved {ar.action_id}: execution={ar.execution_status}")

    # refresh actions from the DB (execution status may have changed)
    final = db.execute(
        select(ApprovalRequest)
        .where(ApprovalRequest.incident_id == incident.id)
    ).scalars().all()
    for ar in final:
        actions.append({"action": ar.action_type, "action_id": ar.action_id,
                        "approval": ar.status, "execution": ar.execution_status})

    action_ids = [ar.action_id for ar in final]
    audit_rows = db.execute(
        select(AuditLog)
        .where(AuditLog.entity_id.in_(action_ids))
    ).scalars().all() if action_ids else []
    return {"incident": incident.incident_uid,
            "actions": [a for a in actions if "action_id" in a],
            "audit_rows": len(audit_rows)}


def _src_ip(db, incident: Incident) -> str:
    from backend.database.models import SecurityEvent
    e = db.execute(
        select(SecurityEvent.src_ip)
        .where(SecurityEvent.id.in_(incident.event_ids or []))
        .order_by(SecurityEvent.failed_login_count.desc())
    ).scalars().first()
    return e or "203.0.113.7"


def _first_user(incident: Incident) -> str:
    return (incident.affected_users or ["a.mehta"])[0]


def _first_asset(incident: Incident) -> str:
    return (incident.affected_assets or ["auth-01"])[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-incidents", type=int, default=3)
    args = ap.parse_args()

    retriever = PolicyRetriever()
    from sqlalchemy import case
    sev_rank = case({"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1},
                    value=Incident.severity)
    results = []
    with session_scope() as db:
        incs = db.execute(
            select(Incident).order_by(sev_rank.desc(), Incident.id)
        ).scalars().all()[:args.max_incidents]
        for inc in incs:
            results.append(run_incident(db, inc, retriever))
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
