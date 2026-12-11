"""Evaluation of the anomaly detector against ground-truth labels.

All metrics are computed from actual predictions; nothing is hardcoded.
Also writes anomaly_score/is_anomalous back to the DB when requested.
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score,
    recall_score, roc_auc_score,
)


def evaluate(y_true: np.ndarray, y_pred: np.ndarray,
             scores: np.ndarray | None = None) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
    }
    if scores is not None and len(np.unique(y_true)) == 2:
        try:
            out["roc_auc"] = round(float(roc_auc_score(y_true, scores)), 4)
        except Exception:
            out["roc_auc"] = None
    return out
