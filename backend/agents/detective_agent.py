"""Detective Agent - incident investigation.

Design decision (important): correlation, classification, severity and
MITRE mapping are DETERMINISTIC, computed from real database evidence
(evidence.py). The local LLM (Ollama) only phrases the investigation
summary from the provided facts, and is clearly marked via llm_used.
When Ollama is unavailable the agent still produces a complete,
rule-based investigation; it never invents evidence.
"""
from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from backend.agents import llm_client
from backend.agents.evidence import EvidenceBundle, gather_evidence

log = logging.getLogger(__name__)

# Rule: (category predicate on stats/events, severity, MITRE techniques)
MITRE_MAP = {
    "BRUTE_FORCE": {"tactics": ["Credential Access", "Initial Access"],
                    "techniques": ["T1110 - Brute Force"]},
    "UNAUTHORIZED_ACCESS": {"tactics": ["Initial Access"],
                            "techniques": ["T1078 - Valid Accounts"]},
    "PRIVILEGE_ESCALATION": {"tactics": ["Privilege Escalation"],
                              "techniques": ["T1068 - Exploitation for Privilege Escalation",
                                             "T1134 - Access Token Manipulation"]},
    "LATERAL_MOVEMENT": {"tactics": ["Lateral Movement"],
                         "techniques": ["T1021 - Remote Services"]},
    "DOS": {"tactics": ["Impact"],
            "techniques": ["T1498 - Network DoS"]},
    "PORT_SCAN": {"tactics": ["Reconnaissance", "Discovery"],
                  "techniques": ["T1046 - Network Service Scanning"]},
    "DATA_EXFILTRATION": {"tactics": ["Exfiltration"],
                          "techniques": ["T1041 - Exfiltration Over C2 Channel",
                                         "T1567 - Exfiltration Over Web Service"]},
    "SUSPICIOUS_PROCESS": {"tactics": ["Execution", "Defense Evasion"],
                           "techniques": ["T1055 - Process Injection",
                                          "T1204 - User Execution"]},
    "FAILED_LOGIN": {"tactics": ["Credential Access"],
                     "techniques": ["T1110 - Brute Force"]},
}

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _max_severity(events: list[dict]) -> str:
    best = "LOW"
    for e in events:
        if e["severity"] in SEVERITY_ORDER and \
           SEVERITY_ORDER.index(e["severity"]) > SEVERITY_ORDER.index(best):
            best = e["severity"]
    return best


def _classify(evidence: EvidenceBundle) -> tuple[str, float, dict]:
    """Pick the dominant attack category from actual event evidence."""
    from collections import Counter
    cats = Counter(e["attack_category"] for e in evidence.core_events
                   if e["attack_category"] not in ("NORMAL",))
    if not cats:
        cats = Counter(e["attack_category"] for e in evidence.core_events)

    stats = evidence.stats
    # multi-stage detection: chain detection takes priority
    categories = set(cats)
    if {"BRUTE_FORCE", "PRIVILEGE_ESCALATION"} <= categories or \
       {"BRUTE_FORCE", "LATERAL_MOVEMENT"} <= categories or \
       {"UNAUTHORIZED_ACCESS", "LATERAL_MOVEMENT"} <= categories:
        return "MULTI_STAGE_INTRUSION", 0.9, cats
    if stats.get("total_data_mb", 0) > 100:
        return "DATA_EXFILTRATION", 0.85, cats
    if stats.get("total_requests", 0) > 20000 or cats.get("DOS", 0) > 50:
        return "DOS", 0.85, cats
    if stats.get("max_failed_login_count", 0) >= 40 or cats.get("BRUTE_FORCE", 0) > 20:
        return "BRUTE_FORCE", 0.9, cats
    top, count = cats.most_common(1)[0]
    confidence = min(0.5 + 0.05 * count, 0.95) if top != "NORMAL" else 0.4
    return top, round(confidence, 2), cats


def _deterministic_summary(evidence: EvidenceBundle, category: str,
                           severity: str, confidence: float) -> str:
    s = evidence.stats
    lines = [
        f"Investigation of {s['n_events']} core events (window {s['window_start']} .. {s['window_end']}).",
        f"Dominant pattern: {category}; severity {severity}; confidence {confidence}.",
        f"Failed logins: {s['n_failed']} (max per-event count {s['max_failed_login_count']}); "
        f"distinct users involved: {s['distinct_users']}.",
        f"Total requests: {s['total_requests']}; exfiltrated volume flagged: {s['total_data_mb']} MB.",
        f"Correlated related events pulled from history: {s['n_related']}.",
        "Affected assets: " + (", ".join(a['hostname'] + f" ({a['criticality']})" for a in evidence.affected_assets) or "none mapped"),
    ]
    cats = sorted({e["attack_category"] for e in evidence.core_events})
    lines.append(f"Observed event categories (evidence): {', '.join(cats)}.")
    return "\n".join(lines)


def _recommendations(category: str, severity: str) -> list[dict]:
    recs: list[dict] = []
    if category in ("BRUTE_FORCE", "MULTI_STAGE_INTRUSION", "UNAUTHORIZED_ACCESS"):
        recs.append({"action": "BLOCK_IP", "target_kind": "source_ip",
                     "note": "Block brute-force source at perimeter firewall"})
        recs.append({"action": "DISABLE_ACCOUNT", "target_kind": "account",
                     "note": "Temporarily disable the targeted account"})
    if category in ("MULTI_STAGE_INTRUSION", "PRIVILEGE_ESCALATION", "LATERAL_MOVEMENT"):
        recs.append({"action": "ISOLATE_HOST", "target_kind": "host",
                     "note": "Isolate the compromised host from the internal network"})
        recs.append({"action": "RESET_CREDENTIALS", "target_kind": "account",
                     "note": "Force credential reset for affected users"})
    if category == "DOS":
        recs.append({"action": "RATE_LIMIT", "target_kind": "source_ip",
                     "note": "Apply rate-limiting / traffic filtering for the flood source"})
    if category == "DATA_EXFILTRATION":
        recs.append({"action": "BLOCK_IP", "target_kind": "destination_ip",
                     "note": "Block the exfiltration destination"})
        recs.append({"action": "ISOLATE_HOST", "target_kind": "host",
                     "note": "Isolate the staging server"})
    if severity == "CRITICAL":
        recs.append({"action": "ESCALATE", "target_kind": "soc_team",
                     "note": "Page the on-call SOC lead (simulated)"})
    recs.append({"action": "PRESERVE_EVIDENCE", "target_kind": "host",
                 "note": "Snapshot volatile data for forensics (simulated)"})
    return recs


def investigate(db: Session, event_ids: list[int],
                incident_uid: str | None = None) -> dict:
    """Full Detective Agent run. Returns an analysis dict (JSON-ready)."""
    evidence = gather_evidence(db, event_ids)
    if not evidence.core_events:
        return {"error": "no events found", "incident_uid": incident_uid}

    category, confidence, cat_counter = _classify(evidence)
    severity = _max_severity(evidence.core_events)
    mitre = MITRE_MAP.get(category if category != "MULTI_STAGE_INTRUSION"
                          else "BRUTE_FORCE", {"tactics": ["Initial Access"], "techniques": []})
    if category == "MULTI_STAGE_INTRUSION":
        mitre = {"tactics": ["Initial Access", "Credential Access",
                             "Privilege Escalation", "Lateral Movement"],
                 "techniques": ["T1110 - Brute Force", "T1078 - Valid Accounts",
                                "T1068 - Exploitation for Privilege Escalation",
                                "T1021 - Remote Services"]}

    summary = _deterministic_summary(evidence, category, severity, confidence)
    llm_used = False
    if llm_client.is_available():
        try:
            system = ("You are a SOC detective agent. Summarize ONLY the facts "
                      "given. Never invent IPs, users, hosts, or outcomes. "
                      "Answer in under 150 words.")
            prompt = (f"Incident {incident_uid}\nEvidence summary:\n{summary}\n"
                      f"Categories observed: {dict(cat_counter)}\n"
                      "Write a concise investigation summary for a bank SOC analyst.")
            narrative = llm_client.generate(prompt, system=system)
            summary = narrative + "\n\n[Deterministic evidence log]\n" + summary
            llm_used = True
        except llm_client.OllamaUnavailable:
            log.info("Ollama unavailable; using deterministic summary")

    return {
        "incident_uid": incident_uid,
        "agent_role": "DETECTIVE",
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "llm_used": llm_used,
        "mitre": mitre,
        "summary": summary,
        "recommendations": _recommendations(category, severity),
        "affected_assets": evidence.affected_assets,
        "affected_users": sorted({e["username"] for e in evidence.core_events
                                  if e["username"] not in ("anonymous",)}),
        "evidence_stats": evidence.stats,
        "evidence_events": [{"event_uid": e["event_uid"], "timestamp": e["timestamp"],
                              "attack_category": e["attack_category"]}
                             for e in evidence.core_events],
    }
