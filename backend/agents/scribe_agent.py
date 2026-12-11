"""Scribe Agent - incident documentation and response playbook generation.

Compiles the incident record (from the DB), Detective findings and the
Compliance decision into: a structured markdown report, a phased response
playbook, and PDF export. Optional LLM polish, clearly flagged.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.agents import llm_client
from backend.config import REPORT_DIR, get_settings
from backend.database.models import (
    AgentAnalysis, ApprovalRequest, Incident, PolicyDecision,
    ResponsePlaybook, SecurityEvent,
)

log = logging.getLogger(__name__)
settings = get_settings()

PHASE_TEMPLATES = {
    "containment": [
        "Block confirmed attacking source IPs at the perimeter firewall (simulated)",
        "Temporarily disable accounts implicated by evidence (simulated)",
        "Isolate compromised hosts from the internal network (simulated, after approval)",
    ],
    "investigation": [
        "Preserve volatile evidence and take forensic snapshots (simulated)",
        "Correlate authentication logs for the affected accounts across all zones",
        "Trace lateral movement paths from compromised hosts",
        "Review privileged-access changes in the management zone",
    ],
    "recovery": [
        "Rebuild or restore affected hosts from known-good images",
        "Reset credentials and re-issue sessions for affected users",
        "Validate integrity of customer data stores",
        "Gradually restore network connectivity with enhanced monitoring",
    ],
    "prevention": [
        "Enforce MFA on all remote access (PCI DSS Req 8)",
        "Tune IDS/IPS rules for the observed attack patterns",
        "Review firewall rule sets and default-deny posture (PCI DSS Req 1)",
        "Schedule a lessons-learned review and update the SOC playbook",
    ],
}


def _detective_output(db: Session, incident: Incident) -> dict | None:
    a = db.execute(
        select(AgentAnalysis)
        .where(AgentAnalysis.incident_id == incident.id,
               AgentAnalysis.agent_role == "DETECTIVE")
        .order_by(AgentAnalysis.created_at.desc())
    ).scalars().first()
    return a.output_json if a else None


def _latest_decisions(db: Session, incident: Incident) -> list[PolicyDecision]:
    return db.execute(
        select(PolicyDecision)
        .where(PolicyDecision.incident_id == incident.id)
        .order_by(PolicyDecision.created_at.desc())
    ).scalars().all()


def build_report_markdown(incident: Incident, detective: dict | None,
                          decisions: list[PolicyDecision],
                          approval_statuses: list[dict] | None) -> str:
    ev = detective or {}
    lines = [
        f"# Incident Report {incident.incident_uid}",
        "",
        f"**Title:** {incident.title}",
        f"**Detected:** {incident.detected_at}",
        f"**Attack category:** {incident.attack_category}",
        f"**Severity:** {incident.severity}",
        f"**Status:** {incident.status}",
        "",
        "## Affected assets",
        *(f"- {a}" for a in (incident.affected_assets or ["(none recorded)"])),
        "",
        "## Affected users",
        *(f"- {u}" for u in (incident.affected_users or ["(none recorded)"])),
        "",
        "## Investigation findings (Detective Agent)",
        f"- Category: {ev.get('category', incident.attack_category)}",
        f"- Confidence: {ev.get('confidence', 'n/a')}",
        f"- MITRE: {', '.join(ev.get('mitre', {}).get('techniques', []))}",
        f"- LLM used: {ev.get('llm_used', False)}",
        "",
        "```", (ev.get("summary") or incident.summary or "no summary recorded"), "```",
        "",
        "## Evidence (linked events)",
        *[f"- {e['event_uid']} ({e['timestamp']}) - {e['attack_category']}"
          for e in ev.get("evidence_events", [])[:20]],
        "",
        "## Compliance decisions (Lawyer Agent)",
    ]
    for d in decisions:
        lines.append(f"- **{d.decision}** - {d.proposed_action[:80]} "
                     f"(risk {d.risk_level}, evidence {d.evidence_count})")
    if not decisions:
        lines.append("- (no compliance evaluations yet)")
    lines += [
        "",
        "## Approval status",
        *(f"- {a}" for a in (approval_statuses or ["- (no approval requests)"])),
        "",
        "---",
        "All data in this report is SYNTHETIC (fictional SentinelBank environment).",
    ]
    return "\n".join(lines)


def build_playbook(db: Session, incident: Incident,
                  detective: dict | None,
                  decisions: list[PolicyDecision]) -> dict:
    """Assemble the phased playbook, gated by compliance decisions."""
    allowed = {d.decision for d in decisions}
    needs_approval = any(d.decision == "REQUIRE_APPROVAL" for d in decisions)

    phases = {ph: list(steps) for ph, steps in PHASE_TEMPLATES.items()}
    playbook = {
        "phases": phases,
        "notes": [],
    }
    if needs_approval:
        playbook["notes"].append(
            "At least one containment action returned REQUIRE_APPROVAL from the "
            "Compliance Agent: simulated execution waits for human approval.")
    if "DENY" in allowed:
        playbook["notes"].append("A proposed action was DENIED by policy and is excluded.")
    for d in decisions:
        if d.decision == "DENY":
            for step in phases["containment"]:
                if d.proposed_action.split(":")[0].lower() in step.lower():
                    phases["containment"].remove(step)
    return playbook


def export_pdf(markdown_text: str, incident_uid: str) -> str:
    """Minimal but real PDF via reportlab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    from xml.sax.saxutils import escape

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"{incident_uid}_report.pdf"
    doc = SimpleDocTemplate(str(path), pagesize=A4,
                            leftMargin=40, rightMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    mono = ParagraphStyle("mono", parent=styles["Code"], fontSize=7.5, leading=9)
    normal = ParagraphStyle("norm", parent=styles["Normal"], fontSize=9, leading=12)
    story = []
    for para in markdown_text.split("\n\n"):
        text = escape(para.strip())
        if text.startswith("#"):
            text = text.lstrip("# ")
            story.append(Paragraph(f"<b>{text}</b>", styles["Heading2"]))
        else:
            text = text.replace("\n", "<br/>")
            story.append(Paragraph(text, mono if text.startswith("Investigation") or "```" in para else normal))
        story.append(Spacer(1, 6))
    doc.build(story)
    return str(path)


def generate_and_store(db: Session, incident: Incident) -> ResponsePlaybook:
    """Full Scribe run: report + playbook persisted; PDF exported."""
    detective = _detective_output(db, incident)
    decisions = _latest_decisions(db, incident)

    approvals = db.execute(
        select(ApprovalRequest)
        .where(ApprovalRequest.incident_id == incident.id)
    ).scalars().all()
    approval_lines = [f"{a.action_id}: {a.action_type} on {a.target} -> "
                      f"{a.status}/{a.execution_status}" for a in approvals]

    md = build_report_markdown(incident, detective, decisions, approval_lines)

    llm_used = False
    if llm_client.is_available():
        try:
            system = ("You are a SOC scribe agent. Rewrite the executive summary of an "
                      "incident report using ONLY the facts given. Under 120 words.")
            summary_fact = (incident.summary or "")[:600]
            polished = llm_client.generate(
                f"Polish this incident summary:\n{summary_fact}", system=system)
            md = md.replace("## Investigation findings",
                            f"## Executive summary (LLM)\n{polished}\n\n## Investigation findings")
            llm_used = True
        except llm_client.OllamaUnavailable:
            pass

    pdf_path = export_pdf(md, incident.incident_uid)
    pb = build_playbook(db, incident, detective, decisions)
    uid = f"PB-{uuid.uuid4().hex[:10]}"
    row = ResponsePlaybook(
        incident_id=incident.id, playbook_uid=uid,
        title=f"Response playbook for {incident.incident_uid}",
        phases=list(pb["phases"].keys()),
        steps=pb,
        report_markdown=md, pdf_path=pdf_path,
    )
    db.add(row)
    db.add(AgentAnalysis(
        incident_id=incident.id, agent_role="SCRIBE",
        input_summary=f"report for {incident.incident_uid}",
        output_json={"playbook_uid": uid, "llm_used": llm_used,
                     "phases": pb["phases"], "notes": pb["notes"]},
        model_name="llama3" if llm_used else "template-engine",
        confidence=None, severity_assessment=None,
    ))
    db.commit()
    return row
