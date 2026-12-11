"""Dataset export (CSV / JSON), split files and stats reports."""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from backend.config import GENERATED_DIR, PROCESSED_DIR
from backend.dataset.generator import GeneratedDataset

FIELDS = [
    "event_uid", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
    "protocol", "src_hostname", "dst_hostname", "username", "event_type",
    "auth_status", "failed_login_count", "request_count", "data_transferred_mb",
    "process_name", "process_cmdline", "severity", "attack_category",
    "is_attack", "scenario_id", "dataset_split",
]


def to_dataframe(ds: GeneratedDataset) -> pd.DataFrame:
    return pd.DataFrame(ds.events, columns=FIELDS)


def export_all(ds: GeneratedDataset, out_dir: Path = GENERATED_DIR) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    df = to_dataframe(ds)

    paths = {}
    full_csv = out_dir / "events_full.csv"
    df.to_csv(full_csv, index=False)
    paths["full_csv"] = str(full_csv)

    full_json = out_dir / "events_full.json"
    df.to_json(full_json, orient="records", date_format="iso")
    paths["full_json"] = str(full_json)

    for split in ("train", "val", "test"):
        sub = df[df["dataset_split"] == split]
        csv_path = out_dir / f"events_{split}.csv"
        sub.to_csv(csv_path, index=False)
        paths[f"{split}_csv"] = str(csv_path)
        paths[f"{split}_rows"] = len(sub)

    stats_path = out_dir / "dataset_stats.json"
    stats_path.write_text(json.dumps(ds.stats, indent=2, default=str), encoding="utf-8")
    paths["stats"] = str(stats_path)

    # class distribution per split (leakage check aid)
    dist = {}
    for split in ("train", "val", "test"):
        sub = df[df["dataset_split"] == split]
        dist[split] = sub["attack_category"].value_counts().to_dict()
    dist_path = out_dir / "class_distribution.json"
    dist_path.write_text(json.dumps(dist, indent=2, default=str), encoding="utf-8")
    paths["class_distribution"] = str(dist_path)

    return paths


def export_processed(df: pd.DataFrame, name: str = "features") -> Path:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    p = PROCESSED_DIR / f"{name}.parquet"
    try:
        df.to_parquet(p)
    except Exception:
        p = PROCESSED_DIR / f"{name}.csv"
        df.to_csv(p, index=False)
    return p
