"""Page: Live Security Monitoring (styled)."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import streamlit as st

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, kpi_row, section, chips_row  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Live Monitoring", page_icon="📡", layout="wide")
apply()
hero("📡 Live Security Monitoring",
     "Replay engine over the synthetic event store — NOT real bank traffic",
     chips=[("REPLAY MODE", "ch-info"), ("AUTO-SCORED", "ch-allow")])

st.cache_data.clear()
@st.cache_data(ttl=8)
def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=30, trust_env=False)
    r.raise_for_status()
    return r.json()


with st.sidebar:
    st.markdown('<div class="brand-mini">SentinelBank SOC</div>', unsafe_allow_html=True)
    st.header("🎛️ Filters")
    category = st.selectbox("Attack category",
                            ["", "NORMAL", "BRUTE_FORCE", "DOS", "PORT_SCAN",
                             "SUSPICIOUS_PROCESS", "UNAUTHORIZED_ACCESS",
                             "DATA_EXFILTRATION", "FAILED_LOGIN",
                             "LATERAL_MOVEMENT", "PRIVILEGE_ESCALATION"])
    anomalous_only = st.toggle("Anomalous only", value=True)
    limit = st.slider("Feed size", 50, 500, 150)
    auto = st.toggle("Auto-refresh", value=True)

stats = get("/api/stats")
llm = get("/api/llm/status")["available"]
kpi_row([
    ("📡", "events in store", f"{stats['total_events']:,}", "c-cyan"),
    ("🧠", "scored anomalies", f"{stats['total_anomalies']:,}", "c-amber"),
    ("🗂️", "incidents", str(stats["total_incidents"]), "c-violet"),
    ("🤖", "agent mode", "LLM" if llm else "rule-engine", "c-green"),
], cols=4)

params = {"limit": limit}
if category:
    params["category"] = category
if anomalous_only:
    params["anomalous_only"] = "true"

events = get("/api/events", params)
section("Event feed", "click rows to inspect; export below")
if events:
    df = pd.DataFrame(events)
    st.dataframe(df[["timestamp", "src_ip", "src_hostname", "dst_ip",
                      "dst_hostname", "username", "event_type", "auth_status",
                      "failed_login_count", "attack_category", "severity",
                      "anomaly_score"]], use_container_width=True, height=520)
    st.download_button("⬇️ Export feed (CSV)", df.to_csv(index=False),
                       "live_monitoring_feed.csv", "text/csv")
    sel = st.selectbox("Inspect event", df["event_uid"])
    row = df[df.event_uid == sel].iloc[0]
    chips_row([(row["attack_category"], "ch-crit" if row["attack_category"] != "NORMAL" else "ch-allow"),
              (f"severity {row['severity']}", "ch-warn"),
              (f"score {row['anomaly_score']}", "ch-info"),
              (row["auth_status"], "ch-vio")])
    st.json(row.to_dict())
else:
    st.info("No events matched the filter.")

if auto:
    import time as _t
    _t.sleep(4)
    st.rerun()
