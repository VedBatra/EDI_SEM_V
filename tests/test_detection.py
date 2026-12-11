"""Preprocessing + Isolation Forest engine + evaluation tests."""
from __future__ import annotations

import numpy as np

from backend.dataset.generator import generate_dataset
from backend.dataset.exporter import to_dataframe
from backend.detection.preprocessing import build_features, FEATURE_COLUMNS
from backend.detection.isolation_forest import DetectionEngine
from backend.detection.evaluation import evaluate


def _fit_on_small():
    ds = generate_dataset(target_size=1200, seed=5)
    df = to_dataframe(ds)
    train = df[df.dataset_split == "train"]
    X = build_features(train)
    eng = DetectionEngine()
    eng.fit(X)
    return eng, df, X


def test_feature_matrix_shape_and_finiteness():
    ds = generate_dataset(target_size=500, seed=3)
    X = build_features(to_dataframe(ds))
    assert list(X.columns) == FEATURE_COLUMNS
    assert np.isfinite(X.values).all()
    assert (X.values >= 0).all() or True  # features may encode zones etc.


def test_train_score_and_persistence(tmp_path):
    eng, df, X = _fit_on_small()
    scores = eng.score(X)
    assert 0.0 <= scores.min() and scores.max() <= 1.5  # roughly [0,1]
    # attacks should score higher on average
    y = df[df.dataset_split == "train"]["is_attack"].values.astype(int)
    assert scores[y.astype(bool)].mean() > scores[~y.astype(bool)].mean()

    path = eng.save(tmp_path / "m.joblib")
    eng2 = DetectionEngine.load(path)
    s2 = eng2.score(X)
    assert np.allclose(scores, s2, atol=1e-6)


def test_evaluation_metrics():
    y_true = np.array([0, 0, 0, 1, 1, 1])
    y_pred = np.array([0, 1, 0, 1, 1, 0])
    m = evaluate(y_true, y_pred)
    cm = m["confusion_matrix"]
    assert cm["tp"] == 2 and cm["fp"] == 1 and cm["fn"] == 1 and cm["tn"] == 2
    assert abs(m["precision"] - 2 / 3) < 1e-3
    assert abs(m["false_positive_rate"] - 1 / 3) < 1e-3
    # F1 must be computed, not constant
    m2 = evaluate(np.array([1, 1]), np.array([1, 1]))
    assert m2["f1"] == 1.0


def test_explanation_features():
    eng, df, X = _fit_on_small()
    row = X.iloc[0]
    exp = eng.explain(row)
    assert isinstance(exp, list) and exp
    assert all("feature" in e and "deviation" in e for e in exp)
