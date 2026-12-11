"""Feature preprocessing for the anomaly detection engine.

Turns raw security-event rows (DB model or dict) into a numeric feature
matrix. Handles missing values, categorical encoding (fixed vocabularies so
train and inference agree), and derived behavioral features (is_external,
failed-login rate proxies, port bucketing, etc.).
"""
from __future__ import annotations

import numpy as np
import pandas as pd

# Fixed vocabularies: unseen categories map to 0 ("OTHER")
PROTOCOLS = ["TCP", "UDP", "ICMP", "LOCAL"]
EVENT_TYPES = ["authentication", "http_request", "database_access",
               "remote_session", "service_call", "process_execution",
               "connection_attempt", "file_transfer"]
AUTH_STATUS = ["SUCCESS", "FAILED", "N/A"]

WELL_KNOWN_PORTS = [22, 80, 139, 389, 443, 445, 5432, 1521, 1812, 3389,
                   5000, 5985, 636, 8443, 8447]

FEATURE_COLUMNS = [
    "src_port_bucket", "dst_port_well_known", "dst_port_bucket",
    "protocol_code", "event_type_code", "auth_status_code",
    "failed_login_count", "failed_login_log", "request_count",
    "request_count_log", "data_transferred_mb", "data_mb_log",
    "is_external_src", "is_internal_dst", "src_zone_code", "dst_zone_code",
    "hour_of_day", "is_after_hours", "is_local_process", "port_rarity",
]


def _zone_of_ip(ip: str) -> int:
    """Map synthetic IP plan to zone codes: 0 external, 1 mgmt, 2 dmz, 3 core, 4 internal."""
    if ip.startswith("203.") or ip.startswith("198."):
        return 0
    if ip.startswith("10.40."):
        return 1
    if ip.startswith("10.20."):
        return 2
    if ip.startswith("10.30."):
        return 3
    if ip.startswith("10."):
        return 4
    return 0


def events_to_dataframe(rows: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame(rows)
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    return df


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    """Return the numeric feature frame aligned to FEATURE_COLUMNS."""
    f = pd.DataFrame(index=df.index)

    def port_bucket(p: pd.Series) -> pd.Series:
        return pd.cut(p.fillna(0), bins=[-1, 1023, 49151, 65535],
                      labels=[0, 1, 2]).astype(int)

    f["src_port_bucket"] = port_bucket(df["src_port"])
    f["dst_port_bucket"] = port_bucket(df["dst_port"])
    f["dst_port_well_known"] = df["dst_port"].isin(WELL_KNOWN_PORTS).astype(int)

    f["protocol_code"] = df["protocol"].map(
        {p: i + 1 for i, p in enumerate(PROTOCOLS)}).fillna(0).astype(int)
    f["event_type_code"] = df["event_type"].map(
        {t: i + 1 for i, t in enumerate(EVENT_TYPES)}).fillna(0).astype(int)
    f["auth_status_code"] = df["auth_status"].map(
        {a: i + 1 for i, a in enumerate(AUTH_STATUS)}).fillna(0).astype(int)

    f["failed_login_count"] = df["failed_login_count"].fillna(0).clip(0, 1000)
    f["failed_login_log"] = np.log1p(f["failed_login_count"])
    f["request_count"] = df["request_count"].fillna(1).clip(0, 10000)
    f["request_count_log"] = np.log1p(f["request_count"])
    f["data_transferred_mb"] = df["data_transferred_mb"].fillna(0.0).clip(0, 5000)
    f["data_mb_log"] = np.log1p(f["data_transferred_mb"])

    f["is_external_src"] = df["src_ip"].str.startswith(("203.", "198.")).astype(int)
    f["is_internal_dst"] = (~df["dst_ip"].str.startswith(("203.", "198."))).astype(int)
    f["src_zone_code"] = df["src_ip"].map(_zone_of_ip)
    f["dst_zone_code"] = df["dst_ip"].map(_zone_of_ip)

    if "timestamp" in df.columns:
        hours = df["timestamp"].dt.hour
        f["hour_of_day"] = hours.fillna(12)
        f["is_after_hours"] = ((hours < 8) | (hours > 19)).fillna(False).astype(int)
    else:
        f["hour_of_day"], f["is_after_hours"] = 12, 0

    f["is_local_process"] = (df["protocol"] == "LOCAL").astype(int)
    f["port_rarity"] = (~df["dst_port"].isin(WELL_KNOWN_PORTS)).astype(int)

    # missing value guard
    f = f.fillna(0)
    return f[FEATURE_COLUMNS].astype(float)
