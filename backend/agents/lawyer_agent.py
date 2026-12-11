"""Lawyer / Compliance Agent - RAG-based policy validation of response actions.

Decision procedure (deterministic core, evidence from the policy KB):
1. Retrieve policy sections relevant to the proposed action + incident.
2. Match the action against the internal SOC playbook matrix (which encodes
   NIST/ISO/PCI/RBI-consistent containment rules).
3. Decide ALLOW / DENY / REQUIRE_APPROVAL. If retrieval returns no usable
   evidence, the decision is REQUIRE_APPROVAL (never invent a rule).
The LLM (optional) only phrases the explanation; decision is rule-based.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from backend.agents import llm_client
from backend.config import get_settings
from backend.database.models import AgentAnalysis, Incident, PolicyDecision

log = logging.getLogger(__name__)
settings = get_settings()

# action -> (base decision when evidence ok, risk, policy anchors)
ACTION_MATRIX = {
    "BLOCK_IP":            ("ALLOW", "MEDIUM", "NIST CSF RS.MI; NIST SP800-61 Sec 2.3.2; PCI DSS Req 1; RBI SOC duties"),
    "RATE_LIMIT":          ("ALLOW", "LOW",    "NIST SP800-61 containment; internal playbook (pre-approved for DoS)"),
    "DISABLE_ACCOUNT":     ("ALLOW", "MEDIUM", "ISO 27001 A.5.18/A.8.2 access revocation; PCI DSS Req 8 lockout"),
    "RESET_CREDENTIALS":   ("ALLOW", "MEDIUM", "ISO 27001 A.8.5 secure authentication; PCI DSS Req 8"),
    "ISOLATE_HOST":        ("REQUIRE_APPROVAL", "HIGH", "NIST SP800-61 Sec 2.3.2 (service availability trade-off); ISO 27001 A.5.26; internal playbook (CRITICAL assets need approval)"),
    "ESCALATE":            ("ALLOW", "LOW",    "RBI CCMP; internal playbook"),
    "PRESERVE_EVIDENCE":   ("ALLOW", "LOW",    "ISO 27001 A.5.28; NIST SP800-61 evidence handling"),
}

# actions on CRITICAL business assets always need human approval
CRITICAL_ASSET_ACTIONS = {"ISOLATE_HOST", "BLOCK_IP"}

RETRIEVAL_EVIDENCE_FLOOR = 0.35  # cosine similarity below this = weak evidence


def _incident_context(incident: Incident, analysis_out: dict | None) -> str:
    return (f"incident {incident.incident_uid}: category {incident.attack_category}, "
            f"severity {incident.severity}, affected assets "
            f"{', '.join(incident.affected_assets or [])}")


def evaluate_action(db: Session, incident: Incident, action_type: str,
                    target: str, justification: str = "",
                    retriever=None) -> dict:
    """Full compliance evaluation of one proposed action. Persists nothing."""
    from backend.rag.policy_retriever import PolicyRetriever
    if retriever is None:
        retriever = PolicyRetriever()

    incident_ctx = _incident_context(incident, None)
    query = (f"Is the response action {action_type} on {target} permissible for a bank? "
             f"Context: {incident_ctx}. Consider containment, access control, "
             "evidence preservation and customer impact.")
    hits = retriever.query(query, top_k=settings.rag_top_k)
    strong_hits = [h for h in hits if h["score"] >= RETRIEVAL_EVIDENCE_FLOOR]

    base, risk, anchors = ACTION_MATRIX.get(
        action_type, ("REQUIRE_APPROVAL", "MEDIUM", "no playbook entry"))
    references = [h for h in strong_hits[:4]]

    # escalate conditions
    decision = base
    reasons = []
    if action_type in CRITICAL_ASSET_ACTIONS and incident.severity == "CRITICAL":
        decision = "REQUIRE_APPROVAL"
        reasons.append("action targets infrastructure implicated in a CRITICAL incident; "
                        "human approval required per internal SOC playbook")
    if not strong_hits:
        if decision == "ALLOW":
            decision = "REQUIRE_APPROVAL"
        reasons.append("policy retrieval returned no strong evidence; refusing to "
                        "decide without policy support")
    if action_type not in ACTION_MATRIX:
        reasons.append(f"action {action_type} is not in the approved playbook matrix")

    if decision == "ALLOW":
        reasons.append(f"action {action_type} is consistent with documented containment "
                       f"practice: {anchors}")
    elif decision == "REQUIRE_APPROVAL":
        reasons.append(f"policy support exists ({anchors}) but the action needs a human "
                       "sign-off before simulated execution")
    else:
        reasons.append(f"action {action_type} denied by policy matrix: {anchors}")

    explanation = ("; ".join(reasons) + ". References: " +
                   "; ".join(f"{r['doc_title']} :: {r['heading']} ({r['score']:.2f})"
                             for r in references) or "none")

    llm_used = False
    if llm_client.is_available() and references:
        try:
            system = ("You are a compliance officer for a bank. Explain a response-"
                      "action decision ONLY from the given policy references. Do not "
                      "invent rules. Under 120 words.")
            prompt = (f"Action: {action_type} on {target}.\nDecision: {decision}.\n"
                      f"Reasons: {'; '.join(reasons)}\nPolicy references:\n" +
                      "\n".join(r["snippet"][:400] for r in references))
            explanation = llm_client.generate(prompt, system=system) + \
                "\n[Deterministic references]\n" + explanation
            llm_used = True
        except llm_client.OllamaUnavailable:
            pass

    return {
        "incident_uid": incident.incident_uid,
        "action_type": action_type, "target": target,
        "decision": decision, "reason": explanation,
        "relevant_policy": anchors,
        "retrieved_references": references,
        "risk_level": risk,
        "evidence_count": len(strong_hits),
        "llm_used": llm_used,
    }


def evaluate_and_store(db: Session, incident: Incident, action_type: str,
                       target: str, justification: str = "",
                       retriever=None) -> PolicyDecision:
    """Evaluate and persist a PolicyDecision row."""
    result = evaluate_action(db, incident, action_type, target,
                              justification, retriever)
    pd = PolicyDecision(
        incident_id=incident.id,
        proposed_action=f"{action_type}:{target} - {justification}",
        decision=result["decision"], reason=result["reason"],
        relevant_policy=result["relevant_policy"],
        retrieved_references=result["retrieved_references"],
        risk_level=result["risk_level"],
        evidence_count=result["evidence_count"],
    )
    db.add(pd)
    db.flush()
    db.add(AgentAnalysis(
        incident_id=incident.id, agent_role="LAWYER",
        input_summary=f"{action_type} on {target}",
        output_json=result,
        model_name="llama3" if result["llm_used"] else "rule-engine+RAG",
        confidence=min(0.99, 0.5 + 0.1 * result["evidence_count"]),
        severity_assessment=None,
    ))
    db.commit()
    return pd
