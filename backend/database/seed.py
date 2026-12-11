"""Seed SentinelBank assets/users and bulk-ingest generated events."""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.dataset.environment import ASSETS, USERS
from backend.database.models import Asset, User, SecurityEvent

log = logging.getLogger(__name__)


def seed_assets_users(db: Session) -> dict:
    """Idempotent seeding of the synthetic environment."""
    existing_assets = db.scalar(select(Asset.id).limit(1))
    if existing_assets is None:
        db.add_all([Asset(
            hostname=a.hostname, ip_address=a.ip, asset_type=a.asset_type,
            network_zone=a.zone, criticality=a.criticality,
            department=a.department, os_platform=a.os_platform,
            is_synthetic=True) for a in ASSETS])
        db.flush()
    existing_users = db.scalar(select(User.id).limit(1))
    if existing_users is None:
        db.add_all([User(
            username=u.username, full_name=u.full_name,
            email=f"{u.username.replace('.', '')}@sentinelbank.example",
            department=u.department, role=u.role,
            is_admin=u.is_admin,
            is_service_account=u.username.startswith("svc_"),
            is_synthetic=True) for u in USERS])
        db.flush()
    db.commit()
    return {"assets": db.query(Asset).count(), "users": db.query(User).count()}


def ingest_events(db: Session, events: list[dict], batch_size: int = 2000) -> int:
    """Bulk insert generated event rows, resolving FKs by hostname/username."""
    asset_by_ip = {a.ip_address: a for a in db.query(Asset).all()}
    user_by_name = {u.username: u for u in db.query(User).all()}

    inserted = 0
    for i in range(0, len(events), batch_size):
        batch = events[i:i + batch_size]
        rows = []
        for e in batch:
            rows.append(SecurityEvent(
                event_uid=e["event_uid"],
                timestamp=e["timestamp"],
                src_ip=e["src_ip"], dst_ip=e["dst_ip"],
                src_port=e["src_port"], dst_port=e["dst_port"],
                protocol=e["protocol"],
                src_hostname=e["src_hostname"], dst_hostname=e["dst_hostname"],
                username=e["username"],
                event_type=e["event_type"],
                auth_status=e["auth_status"],
                failed_login_count=e["failed_login_count"],
                request_count=e["request_count"],
                data_transferred_mb=e["data_transferred_mb"],
                process_name=e["process_name"],
                process_cmdline=e["process_cmdline"],
                severity=e["severity"],
                attack_category=e["attack_category"],
                is_attack=e["is_attack"],
                scenario_id=e["scenario_id"],
                dataset_split=e["dataset_split"],
                src_asset_id=(asset_by_ip.get(e["src_ip"]).id
                               if asset_by_ip.get(e["src_ip"]) else None),
                dest_asset_id=(asset_by_ip.get(e["dst_ip"]).id
                               if asset_by_ip.get(e["dst_ip"]) else None),
                user_id=(user_by_name.get(e["username"]).id
                         if user_by_name.get(e["username"]) else None),
            ))
        db.add_all(rows)
        db.commit()
        inserted += len(rows)
    log.info("Ingested %s security events", inserted)
    return inserted
