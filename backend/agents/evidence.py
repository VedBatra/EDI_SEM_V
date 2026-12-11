"""Evidence gathering: pull real, related events for an incident from SQLite.

The Detective Agent may ONLY reason over evidence returned by this module;
it never invents IPs, hosts, users or outcomes.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from backend.database.models import Asset, SecurityEvent


@dataclass
class EvidenceBundle:
    core_events: list[dict] = field(default_factory=list)     # the incident's events
    related_events: list[dict] = field(default_factory=list)   # same users/hosts, wider window
    affected_assets: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


def _event_to_dict(r: SecurityEvent) -> dict:
    return {
        "id": r.id, "event_uid": r.event_uid,
        "timestamp": r.timestamp.isoformat(),
        "src_ip": r.src_ip, "dst_ip": r.dst_ip,
        "src_port": r.src_port, "dst_port": r.dst_port,
        "protocol": r.protocol,
        "src_hostname": r.src_hostname, "dst_hostname": r.dst_hostname,
        "username": r.username, "event_type": r.event_type,
        "auth_status": r.auth_status,
        "failed_login_count": r.failed_login_count,
        "request_count": r.request_count,
        "data_transferred_mb": r.data_transferred_mb,
        "process_name": r.process_name, "process_cmdline": r.process_cmdline,
        "severity": r.severity, "attack_category": r.attack_category,
        "is_attack": r.is_attack, "scenario_id": r.scenario_id,
        "anomaly_score": r.anomaly_score,
    }


def gather_evidence(db: Session, event_ids: list[int],
                     related_window_minutes: int = 240) -> EvidenceBundle:
    core = db.execute(
        select(SecurityEvent).where(SecurityEvent.id.in_(event_ids))
    ).scalars().all()
    core_dicts = [_event_to_dict(r) for r in core]

    if not core_dicts:
        return EvidenceBundle()

    # raw datetimes for window math (dict values are ISO strings)
    t_min = min(r.timestamp for r in core)
    t_max = max(r.timestamp for r in core)
    ts_min = t_min.replace(tzinfo=None) if getattr(t_min, "tzinfo", None) else t_min
    ts_max = t_max.replace(tzinfo=None) if getattr(t_max, "tzinfo", None) else t_max

    usernames = sorted({e["username"] for e in core_dicts if e["username"] != "anonymous"})
    src_ips = sorted({e["src_ip"] for e in core_dicts})
    hostnames = sorted({e["src_hostname"] for e in core_dicts} |
                       {e["dst_hostname"] for e in core_dicts})

    import datetime as dt
    from sqlalchemy import and_
    window_start = ts_min - dt.timedelta(minutes=related_window_minutes)
    window_end = ts_max + dt.timedelta(minutes=related_window_minutes)

    related_conditions = [SecurityEvent.src_ip.in_(src_ips),
                          SecurityEvent.src_hostname.in_(hostnames),
                          SecurityEvent.dst_hostname.in_(hostnames)]
    if usernames:
        related_conditions.append(SecurityEvent.username.in_(usernames))

    related = db.execute(
        select(SecurityEvent)
        .where(and_(
            SecurityEvent.id.notin_(event_ids),
            or_(*related_conditions),
            SecurityEvent.timestamp >= window_start,
            SecurityEvent.timestamp <= window_end,
        ))
    ).scalars().all()
    related_dicts = [_event_to_dict(r) for r in related[:200]]

    assets = db.execute(
        select(Asset).where(Asset.hostname.in_(hostnames))
    ).scalars().all()
    asset_dicts = [{
        "hostname": a.hostname, "ip": a.ip_address, "type": a.asset_type,
        "zone": a.network_zone, "criticality": a.criticality,
        "department": a.department,
    } for a in assets]

    total_exfil = sum(e["data_transferred_mb"] for e in core_dicts
                      if e["attack_category"] == "DATA_EXFILTRATION")
    stats = {
        "n_events": len(core_dicts),
        "n_related": len(related_dicts),
        "n_failed": sum(1 for e in core_dicts if e["auth_status"] == "FAILED"),
        "max_failed_login_count": max((e["failed_login_count"] for e in core_dicts), default=0),
        "total_requests": sum(e["request_count"] for e in core_dicts),
        "total_data_mb": round(total_exfil, 2),
        "distinct_users": len(usernames),
        "window_start": t_min.isoformat(),
        "window_end": t_max.isoformat(),
    }
    return EvidenceBundle(core_events=core_dicts, related_events=related_dicts,
                          affected_assets=asset_dicts, stats=stats)
