"""Page: AI Agent Analysis (Detective / Lawyer / Scribe)."""
from __future__ import annotations

import os

import httpx
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="AI Agents", page_icon="🤖", layout="wide")
st.title("🤖 AI Agent Analysis")


def call(method, path, json_body=None, params=None):
    r = httpx.request(method, f"{API}{path}", json=json_body, params=params,
                      timeout=180, trust_env=False)
    if r.status_code >= 400:
        st.error(f"{r.status_code}: {r.text}")
        return None
    return r.json()


incidents = call("GET", "/api/incidents", params={"limit": 50})
if not incidents:
    st.info("No incidents. Build incidents from the pipeline first.")
    st.stop()

uid = st.selectbox("Incident",
                   [f"{i['incident_uid']} — {i['attack_category']} ({i['severity']})"
                    for i in incidents])
inc_uid = uid.split(" — ")[0]

tabs = st.tabs(["🕵️ Detective", "⚖️ Lawyer / Compliance", "📝 Scribe"])

with tabs[0]:
    if st.button("Run Detective Agent"):
        with st.spinner("Investigating from real DB evidence..."):
            res = call("POST", "/api/agents/detective/investigate",
                       {"incident_uid": inc_uid})
        if res:
            a = res["analysis"]
            c1, c2 = st.columns(2)
            c1.metric("Category", a["category"])
            c2.metric("Confidence", a["confidence"])
            st.markdown("**MITRE ATT&CK:** " +
                        ", ".join(a["mitre"]["techniques"]))
            st.markdown(f"**LLM used:** {a['llm_used']} "
                        "(rule-engine fallback when Ollama is off)")
            st.markdown(a["summary"])
            st.json({"recommendations": a["recommendations"],
                     "affected_assets": a["affected_assets"]})
    else:
        st.info("Click to run the Detective Agent on this incident "
                "(uses actual events from the database).")

with tabs[1]:
    c1, c2 = st.columns(2)
    action_type = c1.selectbox("Action", ["BLOCK_IP", "ISOLATE_HOST",
                                          "DISABLE_ACCOUNT", "RATE_LIMIT",
                                          "RESET_CREDENTIALS",
                                          "PRESERVE_EVIDENCE", "ESCALATE"])
    target = c2.text_input("Target", "10.20.1.10")
    justification = st.text_area("Justification",
                                  "Containment of detected intrusion")
    if st.button("Evaluate against policies (RAG)"):
        with st.spinner("Retrieving policy sections from ChromaDB..."):
            res = call("POST", "/api/agents/lawyer/evaluate",
                       {"incident_uid": inc_uid, "action_type": action_type,
                        "target": target, "justification": justification})
        if res:
            color = {"ALLOW": "🟢", "DENY": "🔴",
                     "REQUIRE_APPROVAL": "🟡"}.get(res["decision"], "⚪")
            st.markdown(f"## {color} {res['decision']}")
            st.markdown(f"**Risk level:** {res['risk_level']} · "
                        f"**Evidence chunks:** {res['evidence_count']}")
            st.markdown("**Policy anchors:** " + (res["relevant_policy"] or "-"))
            st.markdown("**Reason:**\n\n" + res["reason"])

with tabs[2]:
    if st.button("Generate report & playbook (Scribe)"):
        with st.spinner("Compiling incident documentation..."):
            res = call("POST", "/api/agents/scribe/generate",
                       {"incident_uid": inc_uid})
        if res:
            st.success(f"Playbook {res['playbook_uid']} generated")
            st.markdown("**Phases:** " + ", ".join(res["phases"]))
            with st.expander("Response playbook"):
                st.json(res["markdown"][:200])
            st.markdown(f"PDF report: `{res['pdf_path']}`")
            st.markdown("Open the PDF from the project's `reports/` folder.")
