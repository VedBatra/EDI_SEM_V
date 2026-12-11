"""Dataset generation + schema + leakage tests."""
from __future__ import annotations

import pandas as pd
import pytest

from backend.dataset.generator import generate_dataset
from backend.dataset.exporter import FIELDS, to_dataframe


def test_reproducible_seed():
    a = generate_dataset(target_size=400, seed=7)
    b = generate_dataset(target_size=400, seed=7)
    assert a.events[0]["event_uid"] == b.events[0]["event_uid"]
    assert len(a.events) == len(b.events)


def test_schema_and_categories():
    ds = generate_dataset(target_size=1000, seed=11)
    df = to_dataframe(ds)
    assert list(df.columns) == FIELDS
    cats = set(df.attack_category.unique())
    expected = {"NORMAL", "FAILED_LOGIN", "BRUTE_FORCE", "PORT_SCAN", "DOS",
                "PRIVILEGE_ESCALATION", "LATERAL_MOVEMENT",
                "SUSPICIOUS_PROCESS", "DATA_EXFILTRATION",
                "UNAUTHORIZED_ACCESS"}
    # at least 8 of the 10 categories expected at this size
    assert len(cats & expected) >= 8


def test_no_scenario_leakage():
    ds = generate_dataset(target_size=3000, seed=13)
    scenario_splits = {}
    for e in ds.events:
        sid = e["scenario_id"]
        if sid:
            scenario_splits.setdefault(sid, set()).add(e["dataset_split"])
    for sid, splits in scenario_splits.items():
        assert len(splits) == 1, f"scenario {sid} leaked across splits: {splits}"


def test_multi_stage_chain_exists():
    ds = generate_dataset(target_size=3000, seed=13)
    per_scenario = {}
    for e in ds.events:
        if e["scenario_id"]:
            per_scenario.setdefault(e["scenario_id"], set()).add(e["attack_category"])
    chains = [s for s in per_scenario.values()
              if len(s) >= 3]  # e.g. brute force + priv-esc + lateral
    assert chains, "expected at least one multi-stage chain"


def test_split_ratios():
    ds = generate_dataset(target_size=2000, seed=17)
    counts = ds.split_counts()
    total = sum(counts.values())
    assert 0.60 < counts["train"] / total < 0.80
    assert counts["val"] > 0 and counts["test"] > 0
