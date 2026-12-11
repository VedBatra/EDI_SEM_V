"""SentinelBank SOC — main page (Overview), dark SOC theme.

Run: streamlit run frontend/app.py
Data comes from the FastAPI backend. Autonomous engine runs the agents;
this page summarizes system state.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
from theme import apply, hero, metrics_row  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="SentinelBank SOC", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")
apply()
hero("🛡️ SentinelBank SOC", "Offline Autonomous Cyber Defense Agent — "
     "multi-agent AI framework · SYNTHETIC environment · simulation only")

DARK = {"paper_bgcolor": "rgba(0,0,0,0)", "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"color": "#7d8db5"}}


@st.cache_data(ttl=10)
def get(path: str, params: dict | None = None):
    r = httpx.get(f"{API}{path}", params=params, timeout=30, trust_env=False)
    r.raise_for_status()
    return r.json()


try:
    stats = get("/api/stats")
    auto = get("/api/auto/status")
except Exception:
    st.error("Backend not reachable. Start it: `python run.py api`")
    st.stop()

llm = get("/api/llm/status")["available"]
metrics_row([
    ("events analyzed", f"{stats['total_events']:,}", "v-cyan"),
    ("anomalies", f"{stats['total_anomalies']:,}", "v-amber"),
    ("incidents", stats["total_incidents"], "v-violet"),
    ("critical", stats["critical_incidents"], "v-red"),
    ("open", stats["open_incidents"], "v-white"),
    ("engine", "▶ running" if auto["running"] else "⏸ stopped",
     "v-green" if auto["running"] else "v-red"),
])

st.markdown(
    f'<div class="run-card" style="display:flex;justify-content:space-between;align-items:center;">'
    f'<div><span class="mono" style="color:#7d8db5;">MODE</span> '
    f'<span class="chip chip-{"allow" if llm else "info"}">LLM: {"Ollama 🟢" if llm else "rule-engine"}</span> '
    f'<span class="chip chip-info">autonomous cycles: {auto["cycles"]}</span> '
    f'<span class="chip chip-info">simulated responses only</span></div>'
    f'<div class="mono" style="color:#5b6b93;font-size:.75rem;">SYNTHETIC DATA — fictional bank</div>'
    f'</div>', unsafe_allow_html=True)

left, right = st.columns(2)
with left:
    st.markdown('<div class="sec"><div class="bar"></div>'
                '<h3>Attack distribution</h3></div>', unsafe_allow_html=True)
    dist = stats.get("attack_distribution") or {}
    if dist:
        fig = px.pie(names=list(dist.keys()), values=list(dist.values()), hole=0.55)
        fig.update_traces(marker=dict(line=dict(color="#0a0e1a", width=2),
                                       colors=px.colors.qualitative.Alphabet))
        fig.update_layout(height=360, **DARK, margin=dict(t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)

with right:
    st.markdown('<div class="sec"><div class="bar"></div>'
                '<h3>Incident severity</h3></div>', unsafe_allow_html=True)
    sev = stats.get("severity_distribution") or {}
    if sev:
        order = [s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] if s in sev]
        colors = {"CRITICAL": "#ff2d75", "HIGH": "#ffb020",
                  "MEDIUM": "#00e5ff", "LOW": "#2dd4a0"}
        fig = go.Figure(go.Bar(
            x=order, y=[sev[s] for s in order],
            marker_color=[colors[s] for s in order],
            marker_line=dict(width=0)))
        fig.update_layout(height=360, **DARK, margin=dict(t=10, b=10),
                          bargap=0.45)
        st.plotly_chart(fig, use_container_width=True)

st.markdown('<div class="sec"><div class="bar"></div>'
            '<h3>Latest live traffic (auto-analyzed)</h3></div>',
            unsafe_allow_html=True)
events = get("/api/events", {"limit": 25, "anomalous_only": "false"})
if events:
    df = pd.DataFrame(events).sort_values("timestamp", ascending=False)
    st.dataframe(df[["timestamp", "src_ip", "dst_hostname", "username",
                      "attack_category", "severity", "anomaly_score", "dataset_split"]],
                 use_container_width=True, height=330)

# live feed sparkline of anomaly scores
if events:
    df2 = pd.DataFrame(events)
    df2["ts"] = pd.to_datetime(df2["timestamp"])
    fig = go.Figure(go.Scatter(
        x=df2["ts"], y=df2["anomaly_score"].fillna(0),
        mode="markers", marker=dict(color=df2["anomaly_score"].fillna(0),
                                     colorscale="Turbo", size=8)))
    thr = 0.5164
    fig.add_hline(y=thr, line_dash="dot", line_color="#ff2d75",
                  annotation_text="anomaly threshold")
    fig.update_layout(height=220, **DARK, margin=dict(t=10, b=10))
    st.plotly_chart(fig, use_container_width=True)

st.markdown("---")
st.caption("Pages: ⚡ Autonomous Operations (live agent pipeline) · 📡 Live "
           "Monitoring · 🗂️ Incidents · 🤖 AI Agents · 🕸️ Attack Graph · 🚨 "
           "Response Center · ⚖️ Compliance · 📊 Analytics · 📜 Audit Logs")
