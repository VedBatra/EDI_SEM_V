"""Build incidents from detected anomalies.

Grouping: (a) events sharing a scenario_id (multi-stage chains) form one
incident; (b) remaining anomalous events group by (src_ip, attack_category,
same-day). Only real DB events with is_anomalous=True or is_attack=True are
considered; incidents reference actual event ids.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.agents.detective_agent import investigate
from backend.database.models import AgentAnalysis, Incident, SecurityEvent

log = logging.getLogger(__name__)

SEVERITY_BY_CATEGORY = {
    "DOS": "HIGH", "BRUTE_FORCE": "HIGH", "MULTI_STAGE_INTRUSION": "CRITICAL",
    "DATA_EXFILTRATION": "CRITICAL", "PRIVILEGE_ESCALATION": "CRITICAL",
    "LATERAL_MOVEMENT": "HIGH", "PORT_SCAN": "MEDIUM",
    "SUSPICIOUS_PROCESS": "HIGH", "UNAUTHORIZED_ACCESS": "HIGH",
    "FAILED_LOGIN": "LOW",
}


def build_incidents(db: Session, max_incidents: int = 25,
                    dry_run: bool = False) -> list[dict]:
    evs = db.execute(
        select(SecurityEvent)
        .where((SecurityEvent.is_anomalous == True) | (SecurityEvent.is_attack == True))
        .order_by(SecurityEvent.timestamp)
    ).scalars().all()

    # group 1: by scenario
    groups: dict[str, list[SecurityEvent]] = {}
    loose: list[SecurityEvent] = []
    for e in evs:
        if e.scenario_id:
            groups.setdefault(e.scenario_id, []).append(e)
        else:
            loose.append(e)

    # group 2: loose events by (src_ip, category, day)
    for e in loose:
        key = f"loose-{e.src_ip}-{e.attack_category}-{e.timestamp.date()}"
        groups.setdefault(key, []).append(e)

    # prioritize multi-stage scenarios first
    scen_keys = [k for k in groups if not k.startswith("loose-")]
    loose_keys = [k for k in groups if k.startswith("loose-")]
    scen_keys.sort(key=lambda k: -len(groups[k]))
    loose_keys.sort(key=lambda k: -len(groups[k]))

    created = []
    for key in (scen_keys + loose_keys)[:max_incidents]:
        members = groups[key]
        event_ids = [e.id for e in members]
        analysis = investigate(db, event_ids)  # runs on REAL events
        if "error" in analysis:
            continue
        category = analysis["category"]
        severity = SEVERITY_BY_CATEGORY.get(category, "HIGH")
        uid = f"INC-{uuid.uuid4().hex[:10]}"
        hosts = sorted({e.dst_hostname for e in members} |
                       {e.src_hostname for e in members
                        if e.src_hostname != "external-host"})
        title = (f"{'Multi-stage intrusion' if category == 'MULTI_STAGE_INTRUSION' else category.replace('_', ' ').title()} "
                 f"involving {len(members)} events "
                 f"({'external' if any(e.src_hostname == 'external-host' for e in members) else 'internal'} source)")

        if dry_run:
            created.append({"uid": uid, "category": category, "severity": severity,
                            "events": len(members), "title": title})
            continue

        inc = Incident(
            incident_uid=uid, title=title,
            attack_category=category, severity=severity,
            scenario_id=key if not key.startswith("loose-") else None,
            event_ids=event_ids,
            affected_assets=hosts,
            affected_users=analysis.get("affected_users", []),
            summary=analysis["summary"],
        )
        db.add(inc)
        db.flush()
        db.add(AgentAnalysis(
            incident_id=inc.id, agent_role="DETECTIVE",
            input_summary=f"{len(members)} events, key={key}",
            output_json=analysis, model_name="llama3" if analysis["llm_used"] else "rule-engine",
            confidence=analysis["confidence"],
            severity_assessment=analysis["severity"],
        ))
        db.commit()
        created.append({"uid": uid, "category": category, "severity": severity,
                        "events": len(members), "incident_id": inc.id})

    log.info("Built %s incidents", len(created))
    return created
