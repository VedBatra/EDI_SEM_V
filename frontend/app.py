"""SentinelBank SOC — Overview (dark design system)."""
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
from theme import apply, hero, kpi_row, section, chips_row, plotly_dark  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="SentinelBank SOC", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")
apply()
hero("🛡️ SentinelBank SOC",
     "Offline Autonomous Cyber Defense Agent — multi-agent AI detection, "
     "investigation, compliance & simulated response",
     chips=[("SYNTHETIC ENVIRONMENT", "ch-info"),
            ("AUTONOMOUS ENGINE", "ch-allow"),
            ("SIMULATED RESPONSES ONLY", "ch-warn")])


@st.cache_data(ttl=10)
def get(path: str, params: dict | None = None):
    r = httpx.get(f"{API}{path}", params=params, timeout=30, trust_env=False)
    r.raise_for_status()
    return r.json()


try:
    stats = get("/api/stats")
    auto = get("/api/auto/status")
    llm = get("/api/llm/status")["available"]
except Exception:
    st.error("Backend not reachable. Start it: `python run.py api`")
    st.stop()

kpi_row([
    ("📡", "events analyzed", f"{stats['total_events']:,}", "c-cyan"),
    ("🧠", "anomalies", f"{stats['total_anomalies']:,}", "c-amber"),
    ("🗂️", "incidents", str(stats["total_incidents"]), "c-violet"),
    ("🚨", "critical", str(stats["critical_incidents"]), "c-red"),
    ("⏳", "open", str(stats["open_incidents"]), "c-white"),
    ("⚡", "engine", ("▶ running" if auto["running"] else "⏸ stopped"),
     "c-green" if auto["running"] else "c-red"),
], cols=6)

chips_row([
    (f"LLM: {'Ollama 🟢' if llm else 'rule-engine'}",
     "ch-allow" if llm else "ch-info"),
    (f"autonomous cycles: {auto['cycles']}", "ch-vio"),
    (f"engine errors: {auto['last_error'] or 'none'}", "ch-warn"),
    ("PDF playbooks + audit trail active", "ch-info"),
])

left, right = st.columns(2)
with left:
    section("Attack distribution", "ground-truth categories")
    dist = stats.get("attack_distribution") or {}
    if dist:
        fig = px.pie(names=list(dist.keys()), values=list(dist.values()), hole=0.58)
        fig.update_traces(marker=dict(line=dict(color="#070b14", width=2),
                                       colors=px.colors.qualitative.Vivid_r))
        st.plotly_chart(plotly_dark(fig), use_container_width=True)

with right:
    section("Incident severity", "live incident store")
    sev = stats.get("severity_distribution") or {}
    if sev:
        order = [s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] if s in sev]
        colors = {"CRITICAL": "#fb7185", "HIGH": "#fbbf24",
                  "MEDIUM": "#22d3ee", "LOW": "#34d399"}
        fig = go.Figure(go.Bar(x=order, y=[sev[s] for s in order],
                               marker_color=[colors[s] for s in order],
                               marker_line=dict(width=0)))
        fig.update_layout(height=380, bargap=.45)
        st.plotly_chart(plotly_dark(fig), use_container_width=True)

section("Latest traffic & anomaly scores", "auto-analyzed by the engine")
events = get("/api/events", {"limit": 25})
if events:
    df = pd.DataFrame(events).sort_values("timestamp", ascending=False)
    st.dataframe(df[["timestamp", "src_ip", "dst_hostname", "username",
                      "attack_category", "severity", "anomaly_score", "dataset_split"]],
                 use_container_width=True, height=320)
    df2 = df.copy()
    df2["ts"] = pd.to_datetime(df2["timestamp"])
    fig = go.Figure(go.Scatter(
        x=df2["ts"], y=df2["anomaly_score"].fillna(0), mode="markers",
        marker=dict(color=df2["anomaly_score"].fillna(0), colorscale="Turbo",
                    size=9, line=dict(width=0))))
    fig.add_hline(y=0.5164, line_dash="dot", line_color="#fb7185",
                  annotation_text="anomaly threshold")
    fig.update_layout(height=230)
    st.plotly_chart(plotly_dark(fig), use_container_width=True)

st.markdown('<div class="brand-mini">SentinelBank SOC · offline-first · '
            'synthetic data</div>', unsafe_allow_html=True)
st.caption("Pages: ⚡ Autonomous Operations · 📡 Live Monitoring · 🗂️ "
           "Incidents · 🤖 AI Agents · 🕸️ Attack Graph · 🚨 Response Center · "
           "⚖️ Compliance · 📊 Analytics · 📜 Audit Logs")
