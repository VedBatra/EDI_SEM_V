"""Train the Isolation Forest detector, tune on val, evaluate on test,
persist scores back into the DB, save model + metrics.

Usage:
    python -m scripts.train_detector
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select

from backend.config import GENERATED_DIR, MODEL_DIR, get_settings
from backend.database.db import session_scope
from backend.database.models import SecurityEvent
from backend.detection.isolation_forest import DetectionEngine
from backend.detection.preprocessing import build_features, events_to_dataframe
from backend.detection.evaluation import evaluate

settings = get_settings()


def _load_split_from_db(db, split: str) -> pd.DataFrame:
    rows = db.execute(
        select(SecurityEvent).where(SecurityEvent.dataset_split == split)
    ).scalars().all()
    data = [dict(
        timestamp=r.timestamp, src_ip=r.src_ip, dst_ip=r.dst_ip,
        src_port=r.src_port, dst_port=r.dst_port, protocol=r.protocol,
        event_type=r.event_type, auth_status=r.auth_status,
        failed_login_count=r.failed_login_count, request_count=r.request_count,
        data_transferred_mb=r.data_transferred_mb,
        is_attack=int(r.is_attack), id=r.id,
    ) for r in rows]
    return events_to_dataframe(data)


def main() -> int:
    with session_scope() as db:
        train_df = _load_split_from_db(db, "train")
        val_df = _load_split_from_db(db, "val")
        test_df = _load_split_from_db(db, "test")
        print(f"train={len(train_df)} val={len(val_df)} test={len(test_df)}")

        X_train = build_features(train_df)
        X_val = build_features(val_df)
        X_test = build_features(test_df)
        y_val = val_df["is_attack"].values.astype(int)
        y_test = test_df["is_attack"].values.astype(int)

        print("Fitting Isolation Forest ...")
        eng = DetectionEngine()
        eng.fit(X_train)

        th = eng.tune_threshold(X_val, y_val, target_recall=0.75)
        print(f"Tuned threshold: {th:.4f}")

        scores_test = eng.score(X_test)
        pred_test = scores_test >= th
        metrics = evaluate(y_test, pred_test, scores_test)
        metrics["threshold"] = round(th, 4)
        metrics["n_test"] = int(len(test_df))
        metrics["n_train"] = int(len(train_df))
        print("TEST metrics:", json.dumps(metrics, indent=2))

        model_path = eng.save()

        # write scores back to DB for ALL splits
        for split_name, df, X in (("train", train_df, X_train),
                                  ("val", val_df, X_val),
                                  ("test", test_df, X_test)):
            sc = eng.score(X)
            pred = sc >= th
            for ev_id, s, p in zip(df["id"].values, sc, pred):
                db.execute(
                    SecurityEvent.__table__.update()
                    .where(SecurityEvent.id == int(ev_id))
                    .values(anomaly_score=round(float(s), 6), is_anomalous=bool(p)))
            print(f"scored {split_name}: {int(pred.sum())} anomalous / {len(df)}")

    metrics_path = MODEL_DIR / "evaluation_metrics.json"
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Model: {model_path}\nMetrics: {metrics_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
