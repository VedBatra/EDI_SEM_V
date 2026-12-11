"""Operational endpoints: dataset generation, ingestion, training, pipeline."""
from __future__ import annotations

import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.api.schemas import (
    GenerateDatasetRequest, GenerateDatasetResponse, TrainRequest, TrainResponse,
)
from backend.database.db import get_db, session_scope
from backend.database.models import SecurityEvent
from backend.database.seed import ingest_events, seed_assets_users
from backend.dataset.generator import generate_dataset
from backend.detection.incident_builder import build_incidents
from backend.detection.isolation_forest import DetectionEngine
from backend.detection.preprocessing import build_features, events_to_dataframe

log = logging.getLogger(__name__)
router = APIRouter(prefix="/ops")


@router.post("/generate-dataset", response_model=GenerateDatasetResponse)
def generate_and_ingest(req: GenerateDatasetRequest,
                        db: Session = Depends(get_db)):
    """Regenerate the synthetic dataset (fresh) and ingest into the DB."""
    try:
        from backend.database.db import init_db
        init_db(drop_all=True)
        with session_scope() as s:
            seed_assets_users(s)
            ds = generate_dataset(target_size=req.size, seed=req.seed,
                                   attack_share=req.attack_share)
            n = ingest_events(s, ds.events)
        return GenerateDatasetResponse(
            status="generated+ingested", events_generated=len(ds.events),
            events_ingested=n, stats=ds.stats)
    except Exception as exc:
        raise HTTPException(500, f"generation failed: {exc}") from exc


@router.post("/train", response_model=TrainResponse)
def train_model(req: TrainRequest, db: Session = Depends(get_db)):
    """Train Isolation Forest on the train split, tune on val, score all rows."""
    rows = db.execute(select(SecurityEvent)).scalars().all()
    data = [dict(timestamp=r.timestamp, src_ip=r.src_ip, dst_ip=r.dst_ip,
                 src_port=r.src_port, dst_port=r.dst_port, protocol=r.protocol,
                 event_type=r.event_type, auth_status=r.auth_status,
                 failed_login_count=r.failed_login_count,
                 request_count=r.request_count,
                 data_transferred_mb=r.data_transferred_mb,
                 is_attack=int(r.is_attack), id=r.id,
                 dataset_split=r.dataset_split) for r in rows]
    df = events_to_dataframe(data)
    train = df[df.dataset_split == "train"]
    val = df[df.dataset_split == "val"]
    if train.empty or val.empty:
        raise HTTPException(400, "not enough split data; generate a dataset first")
    eng = DetectionEngine()
    eng.fit(build_features(train))
    th = eng.tune_threshold(build_features(val),
                             val["is_attack"].values.astype(int),
                             target_recall=req.tune_recall)
    path = eng.save()

    from backend.detection.evaluation import evaluate
    test = df[df.dataset_split == "test"]
    scores = eng.score(build_features(test))
    preds = scores >= th
    metrics = evaluate(test["is_attack"].values.astype(int), preds, scores)
    metrics["threshold"] = round(th, 4)

    # write scores back
    for split_name, sub in (("train", train), ("val", val), ("test", test)):
        sc = eng.score(build_features(sub))
        pr = sc >= th
        for ev_id, s, p in zip(sub["id"].values, sc, pr):
            db.execute(SecurityEvent.__table__.update()
                       .where(SecurityEvent.id == int(ev_id))
                       .values(anomaly_score=round(float(s), 6),
                               is_anomalous=bool(p)))
    db.commit()
    return TrainResponse(status="trained", metrics=metrics, model_path=str(path))


@router.post("/build-incidents")
def build_incidents_endpoint(max_incidents: int = 25,
                              db: Session = Depends(get_db)):
    created = build_incidents(db, max_incidents=max_incidents)
    return {"created": len(created), "incidents": created}


@router.get("/model-metrics")
def model_metrics():
    import json
    from pathlib import Path
    from backend.config import MODEL_DIR
    p = MODEL_DIR / "evaluation_metrics.json"
    if not p.exists():
        raise HTTPException(404, "no trained model metrics; run /ops/train first")
    return json.loads(p.read_text(encoding="utf-8"))
