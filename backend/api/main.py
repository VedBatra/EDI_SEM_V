"""API routes: events, incidents, agents, approvals, simulation, audit, stats."""
from __future__ import annotations

import json
import logging
import math

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.agents import llm_client
from backend.agents.detective_agent import investigate
from backend.agents.lawyer_agent import evaluate_and_store
from backend.agents.scribe_agent import generate_and_store
from backend.database.db import get_db
from backend.database.models import (
    AgentAnalysis, ApprovalRequest, AuditLog, Incident, PolicyDecision,
    ResponsePlaybook, SecurityEvent,
)
from backend.api.schemas import (
    DecideRequest, EvaluateActionRequest, EventOut, IncidentOut,
    InvestigateRequest, InvestigateResponse, PolicyDecisionOut,
)

log = logging.getLogger(__name__)
router = APIRouter()


# ── events ────────────────────────────────────────────────────────────────────
@router.get("/events", response_model=list[EventOut])
def list_events(db: Session = Depends(get_db), limit: int = Query(50, le=500),
                offset: int = 0, category: str | None = None,
                anomalous_only: bool = False):
    q = select(SecurityEvent).order_by(SecurityEvent.timestamp.desc())
    if category:
        q = q.where(SecurityEvent.attack_category == category)
    if anomalous_only:
        q = q.where(SecurityEvent.is_anomalous == True)  # noqa: E712
    return db.execute(q.limit(limit).offset(offset)).scalars().all()


@router.get("/events/{event_id}", response_model=EventOut)
def get_event(event_id: int, db: Session = Depends(get_db)):
    e = db.get(SecurityEvent, event_id)
    if not e:
        raise HTTPException(404, f"event {event_id} not found")
    return e


# ── incidents ───────────────────────────────────────────────────────────────
@router.get("/incidents", response_model=list[IncidentOut])
def list_incidents(db: Session = Depends(get_db), limit: int = Query(50, le=200),
                   severity: str | None = None, status: str | None = None):
    q = select(Incident).order_by(Incident.detected_at.desc())
    if severity:
        q = q.where(Incident.severity == severity)
    if status:
        q = q.where(Incident.status == status)
    return db.execute(q.limit(limit)).scalars().all()


@router.get("/incidents/{incident_uid}", response_model=IncidentOut)
def get_incident(incident_uid: str, db: Session = Depends(get_db)):
    inc = db.execute(select(Incident).where(
        Incident.incident_uid == incident_uid)).scalars().one_or_none()
    if not inc:
        raise HTTPException(404, f"incident {incident_uid} not found")
    return inc


@router.get("/incidents/{incident_uid}/agent-analyses")
def get_agent_analyses(incident_uid: str, db: Session = Depends(get_db)):
    inc = db.execute(select(Incident).where(
        Incident.incident_uid == incident_uid)).scalars().one_or_none()
    if not inc:
        raise HTTPException(404, "incident not found")
    rows = db.execute(select(AgentAnalysis).where(
        AgentAnalysis.incident_id == inc.id).order_by(
        AgentAnalysis.created_at)).scalars().all()
    return [{"agent_role": a.agent_role, "created_at": a.created_at.isoformat(),
             "output": a.output_json, "model_name": a.model_name,
             "confidence": a.confidence} for a in rows]


# ── agents ───────────────────────────────────────────────────────────────────
@router.post("/agents/detective/investigate", response_model=InvestigateResponse)
def run_detective(req: InvestigateRequest, db: Session = Depends(get_db)):
    inc = db.execute(select(Incident).where(
        Incident.incident_uid == req.incident_uid)).scalars().one_or_none()
    if not inc:
        raise HTTPException(404, "incident not found")
    analysis = investigate(db, inc.event_ids, incident_uid=inc.incident_uid)
    if "error" in analysis:
        raise HTTPException(400, analysis["error"])
    db.add(AgentAnalysis(incident_id=inc.id, agent_role="DETECTIVE",
                          input_summary=f"re-run for {inc.incident_uid}",
                          output_json=analysis,
                          model_name="llama3" if analysis["llm_used"] else "rule-engine",
                          confidence=analysis["confidence"],
                          severity_assessment=analysis["severity"]))
    db.commit()
    return InvestigateResponse(incident_uid=inc.incident_uid, analysis=analysis)


@router.post("/agents/lawyer/evaluate", response_model=PolicyDecisionOut)
def run_lawyer(req: EvaluateActionRequest, db: Session = Depends(get_db)):
    inc = db.execute(select(Incident).where(
        Incident.incident_uid == req.incident_uid)).scalars().one_or_none()
    if not inc:
        raise HTTPException(404, "incident not found")
    pd = evaluate_and_store(db, inc, req.action_type, req.target,
                            req.justification)
    return pd


@router.post("/agents/scribe/generate")
def run_scribe(req: InvestigateRequest, db: Session = Depends(get_db)):
    inc = db.execute(select(Incident).where(
        Incident.incident_uid == req.incident_uid)).scalars().one_or_none()
    if not inc:
        raise HTTPException(404, "incident not found")
    pb = generate_and_store(db, inc)
    return {"playbook_uid": pb.playbook_uid, "pdf_path": pb.pdf_path,
            "phases": pb.phases, "markdown": (pb.report_markdown or "")[:2000]}


@router.get("/llm/status")
def llm_status():
    return {"available": llm_client.is_available(),
            "models": llm_client.list_models()}


# ── approvals & simulated response ───────────────────────────────────────────
@router.get("/approvals")
def list_approvals(db: Session = Depends(get_db), status: str | None = None):
    q = select(ApprovalRequest).order_by(ApprovalRequest.created_at.desc())
    if status:
        q = q.where(ApprovalRequest.status == status)
    rows = db.execute(q.limit(200)).scalars().all()
    return [{"action_id": a.action_id, "incident_id": a.incident_id,
             "action_type": a.action_type, "target": a.target,
             "justification": a.justification, "status": a.status,
             "execution_status": a.execution_status,
             "decided_by": a.decided_by, "requested_by": a.requested_by,
             "execution_result": a.execution_result} for a in rows]


@router.post("/approvals/decide")
def decide_approval(req: DecideRequest, db: Session = Depends(get_db)):
    from backend.response.simulation import decide
    ar = decide(db, req.action_id, req.approve, req.decided_by)
    if ar is None:
        raise HTTPException(404, "approval not found")
    if ar.status == "PENDING":
        raise HTTPException(409, f"decision failed; request still PENDING")
    return {"action_id": ar.action_id, "status": ar.status,
            "execution_status": ar.execution_status,
            "execution_result": ar.execution_result}


# ── compliance center ────────────────────────────────────────────────────────
@router.get("/compliance/decisions", response_model=list[PolicyDecisionOut])
def list_decisions(db: Session = Depends(get_db), limit: int = 100):
    return db.execute(select(PolicyDecision).order_by(
        PolicyDecision.created_at.desc()).limit(limit)).scalars().all()


@router.get("/compliance/policy-documents")
def list_policy_documents():
    from backend.rag.policy_retriever import PolicyRetriever
    return PolicyRetriever().list_documents()


@router.get("/compliance/policy-search")
def policy_search(q: str = Query(..., min_length=3), top_k: int = 5):
    from backend.rag.policy_retriever import PolicyRetriever
    return PolicyRetriever().query(q, top_k=top_k)


# ── attack graph ─────────────────────────────────────────────────────────────
@router.get("/incidents/{incident_uid}/attack-graph")
def attack_graph(incident_uid: str, db: Session = Depends(get_db)):
    from backend.visualization.attack_graph import build_graph, blast_radius
    inc = db.execute(select(Incident).where(
        Incident.incident_uid == incident_uid)).scalars().one_or_none()
    if not inc:
        raise HTTPException(404, "incident not found")
    G = build_graph(db, inc)
    nodes = [{"id": n, **{k: v for k, v in d.items() if k != "label"}}
             for n, d in G.nodes(data=True)]
    edges = [{"source": u, "target": v, "weight": d["weight"],
              "categories": sorted(d["categories"])}
             for u, v, d in G.edges(data=True)]
    return {"nodes": nodes, "edges": edges, "blast_radius": blast_radius(G)}


# ── audit ───────────────────────────────────────────────────────────────────
@router.get("/audit-logs")
def list_audit(db: Session = Depends(get_db), limit: int = Query(100, le=1000),
               actor: str | None = None, q: str | None = None):
    query = select(AuditLog).order_by(AuditLog.created_at.desc())
    if actor:
        query = query.where(AuditLog.actor.contains(actor))
    rows = db.execute(query.limit(limit)).scalars().all()
    out = [{"id": a.id, "actor": a.actor, "action": a.action,
            "entity_type": a.entity_type, "entity_id": a.entity_id,
            "details": a.details, "outcome": a.outcome,
            "created_at": a.created_at.isoformat()} for a in rows]
    if q:
        out = [r for r in out if q.lower() in json.dumps(r).lower()]
    return out


# ── dashboard stats ──────────────────────────────────────────────────────────
@router.get("/stats")
def stats(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count(SecurityEvent.id)))
    anomalies = db.scalar(select(func.count(SecurityEvent.id)).where(
        SecurityEvent.is_anomalous == True))  # noqa: E712
    incidents = db.scalar(select(func.count(Incident.id)))
    critical = db.scalar(select(func.count(Incident.id)).where(
        Incident.severity == "CRITICAL"))
    open_ = db.scalar(select(func.count(Incident.id)).where(
        Incident.status.in_(["OPEN", "INVESTIGATING", "CONTAINED"])))
    resolved = db.scalar(select(func.count(Incident.id)).where(
        Incident.status.in_(["RESOLVED", "CLOSED"])))
    cats = db.execute(
        select(SecurityEvent.attack_category, func.count(SecurityEvent.id))
        .where(SecurityEvent.is_attack == True)  # noqa: E712
        .group_by(SecurityEvent.attack_category)).all()
    sevs = db.execute(
        select(Incident.severity, func.count(Incident.id))
        .group_by(Incident.severity)).all()
    return {
        "total_events": total or 0,
        "total_anomalies": anomalies or 0,
        "total_incidents": incidents or 0,
        "critical_incidents": critical or 0,
        "open_incidents": open_ or 0,
        "resolved_incidents": resolved or 0,
        "attack_distribution": {c: n for c, n in cats},
        "severity_distribution": {s: n for s, n in sevs},
        "llm_available": llm_client.is_available(),
    }
