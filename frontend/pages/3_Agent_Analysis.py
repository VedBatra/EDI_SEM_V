"""Page: AI Agent Analysis — styled tabs for the three agents."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, section, chips_row, kpi_row  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="AI Agents", page_icon="🤖", layout="wide")
apply()
hero("🤖 AI Agent Analysis",
     "Manual deep-dive: run each specialist agent on any incident — "
     "evidence comes from the database, never invented",
     chips=[("DETECTIVE · LAWYER · SCRIBE", "ch-vio")])

st.cache_data.clear()


def call(method, path, json_body=None, params=None):
    r = httpx.request(method, f"{API}{path}", json=json_body, params=params,
                      timeout=180, trust_env=False)
    if r.status_code >= 400:
        st.error(f"{r.status_code}: {r.text[:200]}")
        return None
    return r.json()


llm = call("GET", "/api/llm/status")
chips_row([("agents online", "ch-allow"),
           (f"LLM: {'Ollama 🟢' if llm['available'] else 'rule-engine'}",
            "ch-info" if llm["available"] else "ch-warn"),
           ("RAG: ChromaDB + MiniLM", "ch-vio")])

incidents = call("GET", "/api/incidents", params={"limit": 50})
if not incidents:
    st.info("No incidents. The autonomous engine creates them each cycle.")
    st.stop()

uid = st.selectbox("Incident",
                   [f"{i['incident_uid']} — {i['attack_category']} "
                    f"({i['severity']})" for i in incidents])
inc_uid = uid.split(" — ")[0]

tabs = st.tabs(["🕵️ Detective", "⚖️ Lawyer / Compliance", "📝 Scribe"])

with tabs[0]:
    if st.button("▶ Run Detective Agent", type="primary"):
        with st.spinner("Investigating from real DB evidence…"):
            res = call("POST", "/api/agents/detective/investigate",
                       {"incident_uid": inc_uid})
        if res:
            a = res["analysis"]
            kpi_row([("🎯", "category", a["category"].replace("_", " "), "c-cyan"),
                     ("🔺", "severity", a["severity"], "c-red"),
                     ("🎯", "confidence", str(a["confidence"]), "c-amber"),
                     ("🤖", "llm used", str(a["llm_used"]), "c-white")], cols=4)
            chips_row([(t, "ch-vio") for t in a["mitre"]["techniques"][:4]])
            section("Investigation summary")
            st.markdown(a["summary"])
            section("Recommended actions")
            chips_row([(r["action"], "ch-info") for r in a["recommendations"]])
            with st.expander("Full structured output"):
                st.json({"mitre": a["mitre"],
                         "recommendations": a["recommendations"],
                         "affected_assets": a["affected_assets"],
                         "evidence_stats": a["evidence_stats"]})
    else:
        st.info("Runs on demand here; the autonomous engine also runs this "
                "agent automatically every cycle.")

with tabs[1]:
    c1, c2 = st.columns(2)
    action_type = c1.selectbox("Action", ["BLOCK_IP", "ISOLATE_HOST",
                                          "DISABLE_ACCOUNT", "RATE_LIMIT",
                                          "RESET_CREDENTIALS",
                                          "PRESERVE_EVIDENCE", "ESCALATE"])
    target = c2.text_input("Target", "10.20.1.10")
    justification = st.text_area("Justification",
                                  "Containment of detected intrusion")
    if st.button("⚖️ Evaluate against policies (RAG)", type="primary"):
        with st.spinner("Retrieving policy sections from ChromaDB…"):
            res = call("POST", "/api/agents/lawyer/evaluate",
                       {"incident_uid": inc_uid, "action_type": action_type,
                        "target": target, "justification": justification})
        if res:
            icon = {"ALLOW": "🟢", "DENY": "🔴",
                    "REQUIRE_APPROVAL": "🟡"}.get(res["decision"], "⚪")
            st.markdown(f"## {icon} {res['decision']}")
            kpi_row([("⚠️", "risk level", res["risk_level"], "c-amber"),
                     ("📚", "evidence chunks", str(res["evidence_count"]), "c-cyan"),
                     ("🔗", "action", action_type, "c-violet")], cols=3)
            st.markdown("**Policy anchors:** " + (res["relevant_policy"] or "-"))
            section("Reason")
            st.markdown(res["reason"])

with tabs[2]:
    if st.button("📝 Generate report & playbook (Scribe)", type="primary"):
        with st.spinner("Compiling incident documentation…"):
            res = call("POST", "/api/agents/scribe/generate",
                       {"incident_uid": inc_uid})
        if res:
            st.success(f"Playbook {res['playbook_uid']} generated")
            chips_row([(p.upper(), "ch-info") for p in res["phases"]])
            st.markdown(f"PDF report: `{res['pdf_path']}` "
                        "(also in the project's `reports/` folder)")
            with st.expander("Report preview"):
                st.markdown(res["markdown"][:1800])
