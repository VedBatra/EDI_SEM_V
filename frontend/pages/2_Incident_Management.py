"""Page: Incident Management."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Incidents", page_icon="🗂️", layout="wide")
st.title("🗂️ Incident Management")


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=30, trust_env=False)
    r.raise_for_status()
    return r.json()


with st.sidebar:
    st.header("Filter")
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
severity_color = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
st.markdown(f"**{len(df)} incidents**")
st.dataframe(df[["incident_uid", "title", "attack_category", "severity",
                  "status", "detected_at"]].assign(
    sev_icon=df["severity"].map(severity_color)),
    use_container_width=True, height=380)

uid = st.selectbox("Open incident detail", df["incident_uid"])
inc = get(f"/api/incidents/{uid}")

st.subheader(f"{severity_color.get(inc['severity'], '')} {inc['incident_uid']} — {inc['title']}")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Category", inc["attack_category"])
c2.metric("Severity", inc["severity"])
c3.metric("Status", inc["status"])
c4.metric("Detected", str(inc["detected_at"])[:19])

st.markdown("**Affected assets:** " + ", ".join(inc["affected_assets"] or []))
st.markdown("**Affected users:** " + ", ".join(inc["affected_users"] or []))
with st.expander("Investigation summary (Detective Agent)"):
    st.markdown(inc["summary"] or "_(no summary)_")

with st.expander("Linked agent analyses"):
    for a in get(f"/api/incidents/{uid}/agent-analyses"):
        st.markdown(f"**{a['agent_role']}** — {a['model_name']} "
                    f"(confidence {a['confidence']})")
        st.json({k: a["output"].get(k) for k in
                 ("category", "severity", "mitre", "decision",
                  "recommendations", "phases", "notes") if k in a["output"]})
