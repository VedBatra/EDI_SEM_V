"""Isolation Forest anomaly detection engine (scikit-learn / PyOD-compatible).

Unsupervised: trained on the feature matrix (labels used only for
threshold tuning on validation split, never for fitting). Provides:
train/persist/load, per-event anomaly scores, threshold classification, and
feature-based explanations (per-record z-like deviations from normal
feature medians).
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from backend.config import get_settings
from backend.detection.preprocessing import build_features, FEATURE_COLUMNS

log = logging.getLogger(__name__)
settings = get_settings()


class DetectionEngine:
    """Wraps scaler + IsolationForest + a decision threshold."""

    def __init__(self, contamination: float | None = None,
                 threshold: float | None = None):
        self.model = IsolationForest(
            n_estimators=settings.iforest_n_estimators,
            contamination=contamination or settings.iforest_contamination,
            random_state=settings.iforest_random_state,
            n_jobs=-1,
        )
        self.scaler = RobustScaler()
        self.threshold = threshold if threshold is not None else settings.anomaly_score_threshold
        self.feature_medians: np.ndarray | None = None

    # ── training ────────────────────────────────────────────────────────
    def fit(self, features: pd.DataFrame) -> "DetectionEngine":
        X = self.scaler.fit_transform(features.values)
        self.feature_medians = np.median(X, axis=0)
        self.model.fit(X)
        return self

    # ── scoring ────────────────────────────────────────────────────────
    def score(self, features: pd.DataFrame) -> np.ndarray:
        """Anomaly score in [0,1]: 1 = most anomalous."""
        X = self.scaler.transform(features.values)
        raw = -self.model.score_samples(X)          # ~[0, 1]; higher = anomalous
        return raw

    def classify(self, features: pd.DataFrame) -> np.ndarray:
        scores = self.score(features)
        return scores >= self.threshold

    def tune_threshold(self, val_features: pd.DataFrame, val_labels: np.ndarray,
                       target_recall: float = 0.75) -> float:
        """Pick the score threshold reaching target attack-recall on val."""
        scores = self.score(val_features)
        # sweep candidate thresholds descending; keep first with recall >= target
        candidates = np.unique(np.quantile(scores, np.linspace(0.5, 0.99, 60)))
        best = float(np.quantile(scores, 0.97))
        for th in np.sort(candidates)[::-1]:
            pred = scores >= th
            recall = pred[val_labels.astype(bool)].mean() if val_labels.any() else 0.0
            if recall >= target_recall:
                best = float(th)
                break
        self.threshold = best
        return best

    # ── explanation ─────────────────────────────────────────────────────
    def explain(self, feature_row: pd.Series | dict) -> list[dict]:
        """Top features whose scaled value deviates most from normal medians."""
        row = pd.Series(feature_row)[FEATURE_COLUMNS].values.astype(float)
        X = self.scaler.transform(row.reshape(1, -1))[0]
        dev = np.abs(X - (self.feature_medians if self.feature_medians is not None else 0))
        order = np.argsort(dev)[::-1][:5]
        return [{"feature": FEATURE_COLUMNS[i],
                 "value": float(row[i]),
                 "deviation": round(float(dev[i]), 3)} for i in order if dev[i] > 1e-6]

    # ── persistence ─────────────────────────────────────────────────────
    def save(self, path: str | Path | None = None) -> Path:
        path = Path(path or settings.model_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({
            "model": self.model, "scaler": self.scaler,
            "threshold": self.threshold,
            "feature_medians": self.feature_medians,
            "feature_columns": FEATURE_COLUMNS,
        }, path)
        log.info("Model saved to %s", path)
        return path

    @classmethod
    def load(cls, path: str | Path | None = None) -> "DetectionEngine":
        path = Path(path or settings.model_path)
        blob = joblib.load(path)
        eng = cls.__new__(cls)
        eng.model = blob["model"]
        eng.scaler = blob["scaler"]
        eng.threshold = blob["threshold"]
        eng.feature_medians = blob["feature_medians"]
        return eng
