"""Autonomous mode endpoints: engine control + live pipeline stream."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import select

from backend.database.db import SessionLocal
from backend.database.models import PipelineRun, PipelineStep
from backend.engine.auto_engine import auto_engine

router = APIRouter(prefix="/auto")


def _runs_payload(limit: int = 10) -> dict:
    db = SessionLocal()
    try:
        runs = db.execute(
            select(PipelineRun).order_by(PipelineRun.id.desc()).limit(limit)
        ).scalars().all()
        run_ids = [r.id for r in runs]
        steps = db.execute(
            select(PipelineStep).where(PipelineStep.run_id.in_(run_ids))
            .order_by(PipelineStep.run_id.desc(), PipelineStep.step_order)
        ).scalars().all() if run_ids else []
        by_run: dict[int, list] = {}
        for s in steps:
            by_run.setdefault(s.run_id, []).append({
                "agent": s.agent, "stage": s.stage, "status": s.status,
                "output": s.output, "at": s.created_at.isoformat()})
        return {"runs": [{
            "run_uid": r.run_uid, "status": r.status,
            "started_at": r.started_at.isoformat(),
            "finished_at": (r.finished_at.isoformat()
                            if r.finished_at else None),
            "n_events": r.n_events, "n_anomalies": r.n_anomalies,
            "n_incidents": r.n_incidents, "incident_uids": r.incident_uids,
            "summary": r.summary, "steps": by_run.get(r.id, []),
        } for r in runs]}
    finally:
        db.close()


@router.post("/start")
def start_engine(interval_seconds: int = 12, batch_size: int = 60):
    started = auto_engine.start(interval_seconds=interval_seconds,
                                batch_size=batch_size)
    return {"started": started, **auto_engine.status()}


@router.post("/stop")
def stop_engine():
    stopped = auto_engine.stop()
    return {"stopped": stopped, **auto_engine.status()}


@router.get("/status")
def engine_status(limit: int = Query(10, le=50)):
    return {**auto_engine.status(), **_runs_payload(limit)}


@router.get("/runs/{run_uid}")
def run_detail(run_uid: str):
    db = SessionLocal()
    try:
        r = db.execute(select(PipelineRun).where(
            PipelineRun.run_uid == run_uid)).scalars().one_or_none()
        if not r:
            raise HTTPException(404, "run not found")
        steps = db.execute(
            select(PipelineStep).where(PipelineStep.run_id == r.id)
            .order_by(PipelineStep.step_order)).scalars().all()
        return {
            "run_uid": r.run_uid, "status": r.status,
            "n_events": r.n_events, "n_anomalies": r.n_anomalies,
            "n_incidents": r.n_incidents, "incident_uids": r.incident_uids,
            "steps": [{"agent": s.agent, "stage": s.stage,
                       "status": s.status, "output": s.output,
                       "at": s.created_at.isoformat()} for s in steps],
        }
    finally:
        db.close()
