"""Page: Autonomous Operations — flagship dark SOC view.

Streams the self-running pipeline: stage chains per run, per-agent
outputs, timeline and a live terminal. No user input needed to run
agents — only approvals are yours.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import (apply, hero, kpi_row, section, chips_row, stage_pills,
                   terminal)  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Autonomous SOC", page_icon="⚡", layout="wide")
apply()
hero("⚡ Autonomous Operations",
     "The engine ingests incoming requests, detects anomalies and runs "
     "Detective → Lawyer → Scribe → Response gate automatically — every cycle",
     chips=[("SELF-RUNNING PIPELINE", "ch-allow"),
            ("HUMANS ONLY APPROVE", "ch-warn"),
            ("FULLY AUDITED", "ch-info")])


def call(method, path, json_body=None, params=None, timeout=30):
    r = httpx.request(method, f"{API}{path}", json=json_body, params=params,
                      timeout=timeout, trust_env=False)
    if r.status_code >= 400:
        st.error(f"{r.status_code}: {r.text[:200]}")
        return None
    return r.json()


st.cache_data.clear()
status = call("GET", "/api/auto/status")
if status is None:
    st.error("Backend not reachable. Start it: `python run.py api`")
    st.stop()

running = status["running"]

with st.sidebar:
    st.markdown('<div class="brand-mini">SentinelBank SOC · engine</div>',
                unsafe_allow_html=True)
    st.header("⚙️ Engine")
    interval = st.slider("Cycle interval (s)", 5, 60, 12)
    batch = st.slider("Batch size", 20, 200, 60)
    refresh = st.slider("UI refresh (s)", 3, 15, 5)
    auto_refresh = st.toggle("Live polling", value=True)
    if st.button("▶️ Start engine" if not running else "⏹️ Stop engine",
                 use_container_width=True,
                 type="primary" if not running else "secondary"):
        if not running:
            call("POST", "/api/auto/start",
                 params={"interval_seconds": interval, "batch_size": batch})
        else:
            call("POST", "/api/auto/stop")
        st.rerun()

err = status.get("last_error")
kpi_row([
    ("⚡", "engine state", "▶ RUNNING" if running else "⏸ STOPPED",
     "c-green" if running else "c-red"),
    ("🔄", "cycles", str(status["cycles"]), "c-cyan"),
    ("📦", "events / cycle", str(status["batch_size"]), "c-violet"),
    ("🛡️", "health", "⚠ error" if err else "nominal", "c-red" if err else "c-amber"),
], cols=4)
if err:
    st.error(f"engine error: {err}")

runs = status.get("runs", [])
section("Live agent pipeline", "every stage of every cycle — automatic")

STAGE_ORDER = [
    ("engine", "REQUESTS_RECEIVED"), ("engine", "ML_ANOMALY_DETECTION"),
    ("detective", "INVESTIGATION"), ("lawyer", "COMPLIANCE_EVALUATION"),
    ("approval", "RESPONSE_GATE"), ("scribe", "REPORT_AND_PLAYBOOK"),
]

terminal_lines = []

for run in runs[:4]:
    r_status = run["status"]
    dot = "dot-run" if r_status == "RUNNING" else "dot-done"
    done = {(s["agent"], s["stage"]) for s in run["steps"]}
    pills = stage_pills(done, STAGE_ORDER)
    inc_chips = "".join(f'<span class="chip ch-crit">🚩 {u}</span>'
                        for u in (run.get("incident_uids") or []))

    st.markdown(f"""
<div class="run-card">
  <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
    <span class="dot {dot}"></span>
    <span class="brand-mini" style="color:#e6edf7;font-size:.8rem;">{run["run_uid"]}</span>
    <span class="chip ch-info">{r_status}</span>
    <span class="chip ch-vio">⏱ {run["started_at"][11:19]}</span>
    <span class="chip ch-info">📥 {run["n_events"]} requests</span>
    <span class="chip ch-warn">🧠 {run["n_anomalies"]} anomalies</span>
    {inc_chips}
  </div>
  <div style="margin-top:10px;">{pills}</div>
</div>""", unsafe_allow_html=True)

    captions = []
    for s in run["steps"]:
        agent, stage, out = s["agent"], s["stage"], s.get("output") or {}
        ts = s["at"][11:19]
        if agent == "engine" and stage == "REQUESTS_RECEIVED":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="a-eng">ENGINE</span> '
                f'received {out.get("ingested")} incoming requests')
            captions.append(("🛰️ Engine — requests received", out))
        elif agent == "engine" and stage == "ML_ANOMALY_DETECTION":
            top = out.get("top_scores") or []
            top_txt = ", ".join(f"#{t.get('event')}→{t.get('score')}" for t in top)
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="a-eng">IFOREST</span> '
                f'{out.get("anomalies")}/{out.get("of")} anomalous (top: {top_txt})')
            captions.append((f"🧠 Isolation Forest — {out.get('anomalies')} flagged", out))
        elif agent == "detective":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="a-det">DETECTIVE</span> '
                f'{out.get("category")} · sev {out.get("severity")} · '
                f'conf {out.get("confidence")} → {out.get("incident")}')
            captions.append((f"🕵️ Detective — {out.get('category')} "
                             f"({out.get('severity')})", out))
        elif agent == "lawyer":
            for d in out.get("decisions", []):
                terminal_lines.append(
                    f'<span class="t">[{ts}]</span> <span class="a-law">LAWYER</span> '
                    f'{d["action"]} on {d["target"]} → {d["decision"]} '
                    f'(evidence {d["evidence"]})')
            captions.append(("⚖️ Lawyer — compliance verdicts", out))
        elif agent == "approval":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="a-app">GATE</span> '
                'ALLOW→simulated · REQUIRE_APPROVAL→yours')
            captions.append(("🚨 Response gate", out))
        elif agent == "scribe":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="a-scr">SCRIBE</span> '
                f'playbook {out.get("playbook")} + PDF report')
            captions.append((f"📝 Scribe — {out.get('playbook')}", out))

    if captions:
        cols = st.columns(min(len(captions), 3))
        for i, (title, out) in enumerate(captions):
            with cols[i % 3]:
                with st.expander(title):
                    st.json(out)

section("Agent activity terminal", "streamed from pipeline_steps")
if terminal_lines:
    terminal(terminal_lines)
else:
    st.info("No cycles yet — press ▶️ Start engine in the sidebar. The full "
            "pipeline then runs itself every cycle.")

st.caption("Autonomous mode: analysis, investigation, compliance evaluation and "
           "playbook generation require no user input. Only impactful response "
           "actions wait for a human decision (Response Center).")

if auto_refresh:
    import time as _t
    _t.sleep(refresh)
    st.rerun()
