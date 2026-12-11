"""Synthetic security-event dataset generator for SentinelBank.

Produces ~`target_size` correlated event records mixing:
  - normal operational traffic (logins, business hours, service calls)
  - isolated attack events (failed logins, scans, odd processes)
  - multi-stage scenarios from scenarios.py (chained, shared scenario_id)

Splits are scenario-aware: every event of one scenario lands in the SAME
split, preventing leakage. Normal events are split randomly.
"""
from __future__ import annotations

import datetime as dt
import random
from collections import Counter
from dataclasses import dataclass, field

from backend.dataset.environment import (
    ASSETS, ATTACKER_IPS, SERVICE_PORTS, SUSPICIOUS_PROCESSES,
    WINDOWS_PROCESSES, LINUX_PROCESSES,
)
from backend.dataset.scenarios import (
    EventDraft, SCENARIO_BUILDERS, _ephemeral_port, _pick_user, _target_asset,
)

# fixed synthetic era for all generated data
BASE_DAY = dt.datetime(2026, 11, 16, tzinfo=dt.timezone.utc)
WORK_START, WORK_END = 9, 18


# ── Normal traffic ────────────────────────────────────────────────────────────

def _business_timestamp(rng: random.Random) -> dt.datetime:
    day = BASE_DAY + dt.timedelta(days=rng.randint(0, 13))
    hour = int(rng.triangular(WORK_START - 2, WORK_END + 2, 13))
    hour = max(0, min(23, hour))
    return day.replace(hour=hour, minute=rng.randint(0, 59), second=rng.randint(0, 59))


def _normal_draft(rng: random.Random) -> EventDraft:
    user = _pick_user(rng)
    if user.username.startswith("svc_"):
        src = rng.choice([a for a in ASSETS if a.zone in ("CORE", "MANAGEMENT")])
        dst = rng.choice([a for a in ASSETS if a.zone == "CORE" and a != src])
        etype, auth = "service_call", "N/A"
    else:
        src = rng.choice([a for a in ASSETS if a.asset_type == "Employee Workstation"])
        dst = rng.choice([a for a in ASSETS if a.zone in ("DMZ", "CORE", "MANAGEMENT") and a != src])
        etype = rng.choices(
            ["authentication", "http_request", "database_access", "remote_session"],
            weights=[4, 5, 2, 1])[0]
        auth = "SUCCESS" if etype == "authentication" else "N/A"

    ports = SERVICE_PORTS.get(dst.asset_type, [443])
    proc = (rng.choice(LINUX_PROCESSES) if "Windows" not in dst.os_platform
            else rng.choice(WINDOWS_PROCESSES))
    is_fail = etype == "authentication" and rng.random() < 0.04
    return EventDraft(
        offset_seconds=0.0,
        src_ip=src.ip, dst_ip=dst.ip,
        src_port=_ephemeral_port(rng), dst_port=rng.choice(ports),
        protocol=rng.choice(["TCP", "TCP", "TCP", "UDP"]),
        src_hostname=src.hostname, dst_hostname=dst.hostname,
        username=user.username, event_type=etype,
        auth_status="FAILED" if is_fail else auth,
        failed_login_count=1 if is_fail else 0,
        request_count=rng.randint(1, 60),
        data_transferred_mb=round(rng.uniform(0.0, 15.0), 3),
        process_name=proc, process_cmdline=None,
        severity="LOW",
        attack_category="FAILED_LOGIN" if is_fail else "NORMAL",
        is_attack=False,
    )


def _isolated_attack_draft(rng: random.Random) -> EventDraft:
    kind = rng.choices(
        ["FAILED_LOGIN", "PORT_SCAN", "SUSPICIOUS_PROCESS", "UNAUTHORIZED_ACCESS"],
        weights=[5, 2, 2, 2])[0]

    if kind == "FAILED_LOGIN":
        user = _pick_user(rng)
        target = _target_asset(rng)
        return EventDraft(0.0, rng.choice(ATTACKER_IPS), target.ip,
                          _ephemeral_port(rng), 443, "TCP", "external-host",
                          target.hostname, user.username, "authentication",
                          "FAILED", rng.randint(2, 12), 1, 0.002,
                          "sshd", None, "LOW", "FAILED_LOGIN", True)

    if kind == "PORT_SCAN":
        target = _target_asset(rng)
        return EventDraft(0.0, rng.choice(ATTACKER_IPS), target.ip,
                          _ephemeral_port(rng), rng.randint(1, 1024), "TCP",
                          "external-host", target.hostname, "anonymous",
                          "connection_attempt", "N/A", 0, rng.randint(5, 60), 0.0,
                          "nmap", f"nmap -sS {target.ip}", "MEDIUM", "PORT_SCAN", True)

    if kind == "SUSPICIOUS_PROCESS":
        ws = rng.choice([a for a in ASSETS if a.asset_type == "Employee Workstation"])
        proc = rng.choice(SUSPICIOUS_PROCESSES)
        return EventDraft(0.0, ws.ip, ws.ip, 0, 0, "LOCAL", ws.hostname,
                          ws.hostname, _pick_user(rng).username,
                          "process_execution", "N/A", 0, 1, 0.0,
                          proc, f"{proc} --synthetic-cmd", "HIGH",
                          "SUSPICIOUS_PROCESS", True)

    ws = rng.choice([a for a in ASSETS if a.asset_type == "Employee Workstation"])
    db = rng.choice([a for a in ASSETS if a.asset_type == "Customer Database Server"])
    return EventDraft(0.0, ws.ip, db.ip, _ephemeral_port(rng), 5432, "TCP",
                      ws.hostname, db.hostname, _pick_user(rng).username,
                      "database_access", "SUCCESS", 0, rng.randint(5, 80),
                      round(rng.uniform(0.1, 25), 2), "psql", None,
                      "MEDIUM", "UNAUTHORIZED_ACCESS", True)


# ── Main generator ───────────────────────────────────────────────────────────

@dataclass
class GeneratedDataset:
    events: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def split_counts(self) -> dict:
        return dict(Counter(e["dataset_split"] for e in self.events))


def generate_dataset(
    target_size: int = 20000,
    seed: int = 42,
    attack_share: float = 0.30,
    scenario_share: float = 0.6,
    days: int = 14,
) -> GeneratedDataset:
    rng = random.Random(seed)
    events: list[dict] = []
    scenario_rows: list[list[int]] = []   # row indices per scenario

    n_attack = int(target_size * attack_share)
    n_chain_target = int(n_attack * scenario_share)
    n_isolated = n_attack - n_chain_target

    # 1) multi-stage scenario chains
    chain_events = 0
    while chain_events < n_chain_target:
        name = rng.choice(list(SCENARIO_BUILDERS))
        res = SCENARIO_BUILDERS[name](rng)
        start = BASE_DAY + dt.timedelta(days=rng.uniform(0, days - 1),
                                        seconds=rng.uniform(0, 3600 * 20))
        rows: list[int] = []
        for e in res.events:
            if chain_events >= n_chain_target:
                break
            ts = start + dt.timedelta(seconds=e.offset_seconds)
            events.append(_to_row(e, ts, res.scenario_id))
            rows.append(len(events) - 1)
            chain_events += 1
        if rows:
            scenario_rows.append(rows)

    # 2) isolated attack events (timestamped anywhere in the window)
    for _ in range(n_isolated):
        d = _isolated_attack_draft(rng)
        ts = BASE_DAY + dt.timedelta(days=rng.uniform(0, days - 1),
                                     seconds=rng.uniform(0, 86400))
        events.append(_to_row(d, ts, None))
        scenario_rows.append([len(events) - 1])

    # 3) normal events fill the remainder
    while len(events) < target_size:
        events.append(_to_row(_normal_draft(rng), _business_timestamp(rng), None))

    # 4) scenario-aware split: whole scenario -> one split
    order = list(range(len(scenario_rows)))
    rng.shuffle(order)
    n_scen = len(order)
    train_cut = int(n_scen * 0.70)
    val_cut = int(n_scen * 0.85)
    for rank, idx in enumerate(order):
        split = "train" if rank < train_cut else "val" if rank < val_cut else "test"
        for r in scenario_rows[idx]:
            events[r]["dataset_split"] = split
    for e in events:
        if e["dataset_split"] is None:
            e["dataset_split"] = rng.choices(["train", "val", "test"],
                                             weights=[70, 15, 15])[0]

    # 5) sort by time, assign ids
    events.sort(key=lambda e: e["timestamp"])
    for i, e in enumerate(events):
        e["event_uid"] = f"EV-{seed:02d}-{i:06d}"

    return GeneratedDataset(events=events, stats=_compute_stats(events))


def _to_row(e: EventDraft, ts: dt.datetime, scenario_id: str | None) -> dict:
    return {
        "event_uid": None,
        "timestamp": ts,
        "src_ip": e.src_ip, "dst_ip": e.dst_ip,
        "src_port": e.src_port, "dst_port": e.dst_port,
        "protocol": e.protocol,
        "src_hostname": e.src_hostname, "dst_hostname": e.dst_hostname,
        "username": e.username,
        "event_type": e.event_type,
        "auth_status": e.auth_status,
        "failed_login_count": e.failed_login_count,
        "request_count": e.request_count,
        "data_transferred_mb": e.data_transferred_mb,
        "process_name": e.process_name,
        "process_cmdline": e.process_cmdline,
        "severity": e.severity,
        "attack_category": e.attack_category,
        "is_attack": e.is_attack,
        "scenario_id": scenario_id,
        "dataset_split": None,
    }


def _compute_stats(events: list[dict]) -> dict:
    cat = Counter(e["attack_category"] for e in events)
    split = Counter(e["dataset_split"] for e in events)
    attack = sum(1 for e in events if e["is_attack"])
    scen = len({e["scenario_id"] for e in events if e["scenario_id"]})
    return {
        "total_events": len(events),
        "attack_events": attack,
        "normal_events": len(events) - attack,
        "attack_ratio": round(attack / max(1, len(events)), 4),
        "scenarios": scen,
        "category_distribution": dict(cat),
        "split_distribution": dict(split),
    }
