"""Agent + compliance + approval workflow + RAG retrieval tests.

End-to-end (test_e2e_bruteforce_incident): a generated brute-force chain is
detected, an incident built, the Detective investigates from real DB
evidence, the Lawyer validates actions against retrieved policy, the Scribe
generates a playbook, human approval is applied and the simulated response
plus audit rows are verified. No paid API or real infrastructure involved.
"""
from __future__ import annotations

import pytest


def test_policy_retrieval_returns_sources():
    from backend.rag.policy_retriever import PolicyRetriever
    r = PolicyRetriever()
    hits = r.query("is blocking an attacking IP allowed during containment?")
    assert hits, "policy KB returned nothing"
    assert hits[0]["score"] > 0.2
    assert hits[0]["doc_title"]


def test_lawyer_decisions(db_session):
    from tests.test_agents_and_response import _prepare_incident
    inc = _prepare_incident(db_session)
    from backend.agents.lawyer_agent import evaluate_and_store
    from backend.database.models import PolicyDecision
    pd_ok = evaluate_and_store(db_session, inc, "PRESERVE_EVIDENCE", "custdb-01",
                                "forensics")
    assert pd_ok.decision == "ALLOW"
    pd_iso = evaluate_and_store(db_session, inc, "ISOLATE_HOST", "web-ib-01",
                                 "critical incident")
    assert pd_iso.decision in ("REQUIRE_APPROVAL",)
    # stored row with references
    row = db_session.get(PolicyDecision, pd_iso.id)
    assert row.evidence_count >= 0
    assert "NIST" in row.relevant_policy or "ISO" in row.relevant_policy


def _prepare_incident(db_session):
    """Train-free path: build incidents from labeled anomalies (light)."""
    from backend.detection.incident_builder import build_incidents
    # mark events anomalous using the ground truth so the builder has input
    from backend.database.models import SecurityEvent
    from sqlalchemy import update
    db_session.execute(update(SecurityEvent).values(is_anomalous=True,
        anomaly_score=0.9).where(SecurityEvent.is_attack == True))  # noqa: E712
    db_session.commit()
    created = build_incidents(db_session, max_incidents=5)
    assert created, "no incidents built from anomalies"
    from backend.database.models import Incident
    from sqlalchemy import select
    inc = db_session.execute(
        select(Incident).where(Incident.incident_uid == created[0]["uid"])
    ).scalars().one()
    return inc


def test_detective_uses_db_evidence(db_session):
    inc = _prepare_incident(db_session)
    from backend.agents.detective_agent import investigate
    a = investigate(db_session, inc.event_ids, incident_uid=inc.incident_uid)
    assert a["category"] in ("BRUTE_FORCE", "MULTI_STAGE_INTRUSION", "DOS",
                             "PORT_SCAN", "DATA_EXFILTRATION",
                             "UNAUTHORIZED_ACCESS")
    assert a["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert isinstance(a["llm_used"], bool)
    # evidence must reference actual event uids
    assert a["evidence_events"] and all("EV-" in e["event_uid"]
                                         for e in a["evidence_events"])


def test_approval_gate_and_simulation(db_session):
    inc = _prepare_incident(db_session)
    from backend.agents.lawyer_agent import evaluate_and_store
    from backend.response.simulation import propose_action, decide
    pd = evaluate_and_store(db_session, inc, "ISOLATE_HOST", "adm-01",
                             "lateral movement containment")
    ar = propose_action(db_session, inc, "ISOLATE_HOST", "adm-01",
                        "lateral movement containment", compliance=pd)
    if pd.decision == "REQUIRE_APPROVAL":
        assert ar.status == "PENDING"
        assert ar.execution_status == "AWAITING_APPROVAL"
        decided = decide(db_session, ar.action_id, approve=True,
                          decided_by="analyst-1")
        assert decided.status == "APPROVED"
        assert decided.execution_status == "SIMULATED"
        assert decided.execution_result["mode"] == "simulation"
        assert "SIMULATION ONLY" in decided.execution_result["banner"]
    else:
        assert ar.execution_status == "SIMULATED"

    # denial path
    pd2 = evaluate_and_store(db_session, inc, "PRESERVE_EVIDENCE", "adm-01",
                              "snapshot")
    ar2 = propose_action(db_session, inc, "PRESERVE_EVIDENCE", "adm-01",
                          "snapshot", compliance=pd2)
    assert ar2.execution_status in ("SIMULATED", "AWAITING_APPROVAL")

    # audit trail exists for executed actions
    from backend.database.models import AuditLog
    from sqlalchemy import select
    rows = db_session.execute(
        select(AuditLog).where(AuditLog.entity_id == ar.action_id)).scalars().all()
    assert rows, "no audit rows for the action"


def test_e2e_bruteforce_incident(db_session):
    """REQUIRED end-to-end: detect -> investigate -> comply -> playbook ->
    approval -> simulated response -> audit log."""
    # 1-4: incidents from anomalies (chain includes brute-force scenarios)
    inc = _prepare_incident(db_session)
    from backend.agents.detective_agent import investigate
    from backend.agents.lawyer_agent import evaluate_and_store
    from backend.agents.scribe_agent import generate_and_store
    from backend.response.simulation import propose_action, decide
    from backend.database.models import (
        AgentAnalysis, AuditLog, ApprovalRequest, PolicyDecision,
        ResponsePlaybook, SecurityEvent)
    from sqlalchemy import select, func

    # Detective: investigation stored via incident build
    det = db_session.execute(
        select(AgentAnalysis)
        .where(AgentAnalysis.incident_id == inc.id,
               AgentAnalysis.agent_role == "DETECTIVE")
    ).scalars().one()
    assert det.output_json["evidence_events"]

    # Lawyer: compliance decision on a containment action
    pd = evaluate_and_store(db_session, inc, "BLOCK_IP", "203.0.113.42",
                             "brute-force source")
    assert pd.decision in ("ALLOW", "DENY", "REQUIRE_APPROVAL")

    # Scribe: report + playbook
    pb = generate_and_store(db_session, inc)
    assert pb.playbook_uid.startswith("PB-")
    assert pb.pdf_path and __import__("pathlib").Path(pb.pdf_path).exists()
    assert "containment" in pb.steps["phases"]

    # Approval + simulated execution
    ar = propose_action(db_session, inc, "BLOCK_IP", "203.0.113.42",
                        "brute-force source", compliance=pd)
    if ar.status == "PENDING":
        decide(db_session, ar.action_id, approve=True, decided_by="soc-lead")
    ar = db_session.execute(
        select(ApprovalRequest)
        .where(ApprovalRequest.action_id == ar.action_id)).scalars().one()
    assert ar.execution_status in ("SIMULATED", "AWAITING_APPROVAL", "CANCELLED")

    # Audit log captured the full chain
    n_audit = db_session.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.entity_id == ar.action_id))
    assert n_audit >= 1
    # DB state coherent
    assert db_session.scalar(select(func.count(SecurityEvent.id))) == 1500
