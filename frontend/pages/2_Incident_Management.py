"""Page: Incident Management (styled)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, kpi_row, section, chips_row  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Incidents", page_icon="🗂️", layout="wide")
apply()
hero("🗂️ Incident Management",
     "Auto-created by the engine from detected anomalies — every field is DB-backed",
     chips=[("AUTO-TRIAGED", "ch-allow"), ("EVIDENCE-LINKED", "ch-info")])


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=30, trust_env=False)
    r.raise_for_status()
    return r.json()


with st.sidebar:
    st.markdown('<div class="brand-mini">SentinelBank SOC</div>', unsafe_allow_html=True)
    st.header("🎛️ Filter")
    severity = st.selectbox("Severity", ["", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    status = st.selectbox("Status", ["", "OPEN", "INVESTIGATING", "CONTAINED",
                                      "RESOLVED", "CLOSED"])

params = {"limit": 100}
if severity:
    params["severity"] = severity
if status:
    params["status"] = status

incidents = get("/api/incidents", params)
if not incidents:
    st.info("No incidents matched.")
    st.stop()

df = pd.DataFrame(incidents)
sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
kpi_row([
    ("🗂️", "incidents listed", str(len(df)), "c-violet"),
    ("🔴", "critical", str((df.severity == "CRITICAL").sum()), "c-red"),
    ("🟠", "high", str((df.severity == "HIGH").sum()), "c-amber"),
    ("⏳", "open", str(df.status.isin(["OPEN", "INVESTIGATING", "CONTAINED"]).sum()), "c-cyan"),
], cols=4)

section("Incident register", "select below for the full dossier")
st.dataframe(df[["incident_uid", "title", "attack_category", "severity",
                  "status", "detected_at"]].assign(
    severity=df["severity"].map(sev_icon) + " " + df["severity"]),
    use_container_width=True, height=380)

uid = st.selectbox("Open incident dossier",
                   [f"{sev_icon.get(i['severity'],'⚪')} {i['incident_uid']} — "
                    f"{i['attack_category']}" for i in incidents])
inc_uid = uid.split("— ")[0].split(" ", 1)[1]
inc = get(f"/api/incidents/{inc_uid}")

section(f"{sev_icon.get(inc['severity'],'⚪')} {inc['incident_uid']}",
        inc["title"][:90])
kpi_row([
    ("🎯", "category", inc["attack_category"].replace("_", " "), "c-cyan"),
    ("🔺", "severity", inc["severity"], "c-red"),
    ("📌", "status", inc["status"], "c-amber"),
    ("🕒", "detected", str(inc["detected_at"])[:16], "c-white"),
], cols=4)

chips_row([("asset · " + a, "ch-vio") for a in (inc["affected_assets"] or [])[:6]]
          + [("user · " + u, "ch-info") for u in (inc["affected_users"] or [])[:4]])

with st.expander("🕵️ Investigation summary (Detective Agent)"):
    st.markdown(inc["summary"] or "_(no summary)_")

section("Linked agent analyses", "deterministic evidence + optional LLM narrative")
for a in get(f"/api/incidents/{inc_uid}/agent-analyses"):
    icon = {"DETECTIVE": "🕵️", "LAWYER": "⚖️", "SCRIBE": "📝"}.get(a["agent_role"], "🤖")
    with st.expander(f"{icon} {a['agent_role']} — {a['model_name']} "
                     f"(confidence {a['confidence']})"):
        st.json({k: a["output"].get(k) for k in
                 ("category", "severity", "mitre", "decision",
                  "recommendations", "phases", "notes", "llm_used")
                 if k in a["output"]})
