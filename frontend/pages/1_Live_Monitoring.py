"""Page: Live Security Monitoring (replay/simulation feed)."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="Live Monitoring", page_icon="📡", layout="wide")
st.title("📡 Live Security Monitoring")
st.caption("Replay engine over the synthetic event store — NOT real bank traffic.")


@st.cache_data(ttl=10)
def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=30, trust_env=False)
    r.raise_for_status()
    return r.json()


with st.sidebar:
    st.header("Filters")
    category = st.selectbox("Attack category",
                            ["", "NORMAL", "BRUTE_FORCE", "DOS", "PORT_SCAN",
                             "SUSPICIOUS_PROCESS", "UNAUTHORIZED_ACCESS",
                             "DATA_EXFILTRATION", "FAILED_LOGIN",
                             "LATERAL_MOVEMENT", "PRIVILEGE_ESCALATION"])
    anomalous_only = st.checkbox("Anomalous only", value=True)
    limit = st.slider("Feed size", 50, 500, 150)
    auto = st.checkbox("Auto-refresh (5s)", value=True)

col_a, col_b, col_c = st.columns(3)
col_a.metric("Events in feed window", limit)
anom = get("/api/stats")["total_anomalies"]
col_b.metric("Total scored anomalies", f"{anom:,}")
col_c.metric("LLM mode", "Ollama" if get("/api/llm/status")["available"] else "rule-engine")

params = {"limit": limit}
if category:
    params["category"] = category
if anomalous_only:
    params["anomalous_only"] = "true"

events = get("/api/events", params)
if events:
    df = pd.DataFrame(events)
    st.dataframe(df[["timestamp", "src_ip", "src_hostname", "dst_ip",
                      "dst_hostname", "username", "event_type", "auth_status",
                      "failed_login_count", "attack_category", "severity",
                      "anomaly_score"]], use_container_width=True, height=520)
    st.download_button("Export feed (CSV)", df.to_csv(index=False),
                       "live_monitoring_feed.csv", "text/csv")
    selected = st.selectbox("Inspect event", df["event_uid"])
    row = df[df.event_uid == selected].iloc[0]
    st.json(row.to_dict())
else:
    st.info("No events matched the filter.")

if auto:
    st.cache_data.clear()
