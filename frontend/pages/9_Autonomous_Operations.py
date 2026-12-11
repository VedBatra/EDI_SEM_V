"""Page: Autonomous Operations — the self-running defense pipeline.

The engine ingests incoming requests, scores them, and runs
Detective -> Lawyer -> Scribe -> Approval automatically. This page
streams every agent stage with its live output. No user input needed.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, metrics_row  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="Autonomous SOC", page_icon="⚡",
                   layout="wide", initial_sidebar_state="expanded")
apply()
hero("⚡ Autonomous Operations",
     "Self-running defense pipeline — incoming requests are analyzed and every "
     "agent stage executes automatically. You only decide approvals.")


def call(method, path, json_body=None, params=None, timeout=30):
    r = httpx.request(method, f"{API}{path}", json=json_body, params=params,
                      timeout=timeout, trust_env=False)
    if r.status_code >= 400:
        st.error(f"{r.status_code}: {r.text[:200]}")
        return None
    return r.json()


status = call("GET", "/api/auto/status")
if status is None:
    st.error("Backend not reachable. Start it: `python run.py api`")
    st.stop()

# ── Engine control ───────────────────────────────────────────────────────────
c1, c2, c3, c4 = st.columns([1, 1, 2, 2])
running = status["running"]

with st.sidebar:
    st.markdown("### ⚙️ Engine control")
    interval = st.slider("Cycle interval (s)", 5, 60, 12)
    batch = st.slider("Batch size (events/cycle)", 20, 200, 60)
    refresh = st.slider("UI refresh (s)", 3, 15, 5)
    auto_refresh = st.toggle("Live polling", value=True)
    if st.button("▶️ Start engine" if not running else "⏹️ Stop engine",
                 use_container_width=True, type="primary" if not running else "secondary"):
        if not running:
            call("POST", "/api/auto/start",
                 json_body=None,
                 params={"interval_seconds": interval, "batch_size": batch})
        else:
            call("POST", "/api/auto/stop")
        st.rerun()

with c1:
    st.markdown(
        f'<div class="metric-card"><div class="val {"v-green" if running else "v-red"}">'
        f'{"RUNNING" if running else "STOPPED"}</div>'
        f'<div class="lbl">engine state</div></div>', unsafe_allow_html=True)
with c2:
    metrics_row([("cycles", str(status["cycles"]), "v-cyan")])
with c3:
    st.markdown(
        f'<div class="metric-card"><div class="val v-white">{status["batch_size"]}'
        f'</div><div class="lbl">events / cycle</div></div>', unsafe_allow_html=True)
with c4:
    err = status.get("last_error")
    st.markdown(
        f'<div class="metric-card"><div class="val {"v-red" if err else "v-green"}">'
        f'{"⚠ error" if err else "no errors"}</div>'
        f'<div class="lbl" style="font-size:.6rem;">{err or "engine healthy"}</div></div>',
        unsafe_allow_html=True)

runs = status.get("runs", [])

# ── Latest run: full agent pipeline ──────────────────────────────────────────
st.markdown('<div class="sec"><div class="bar"></div>'
            '<h3>Live agent pipeline — every stage, automatic</h3></div>',
            unsafe_allow_html=True)

STAGE_ORDER = [
    ("engine", "REQUESTS_RECEIVED"), ("engine", "ML_ANOMALY_DETECTION"),
    ("detective", "INVESTIGATION"), ("lawyer", "COMPLIANCE_EVALUATION"),
    ("approval", "RESPONSE_GATE"), ("scribe", "REPORT_AND_PLAYBOOK"),
]
AGENT_ICON = {"engine": "🛰️", "detective": "🕵️", "lawyer": "⚖️",
              "scribe": "📝", "approval": "🚨"}

terminal_lines = []

for run in runs[:4]:
    r_status = run["status"]
    dot = "dot-run" if r_status == "RUNNING" else "dot-done"
    done_stages = {(s["agent"], s["stage"]) for s in run["steps"]}

    pills = ""
    for agent, stage in STAGE_ORDER:
        if (agent, stage) in done_stages:
            pills += f'<span class="stage-pill p-done">{stage}</span>'
        else:
            pills += f'<span class="stage-pill p-run">…{stage}</span>'

    inc_links = " ".join(
        f'<span class="chip chip-crit">{u}</span>'
        for u in (run.get("incident_uids") or []))

    st.markdown(f"""
<div class="run-card">
  <div class="run-head">
    <span class="dot {dot}"></span>
    <span class="mono" style="color:#e2e8f0;font-weight:600;font-size:.9rem;">{run["run_uid"]}</span>
    <span class="chip chip-info">{r_status}</span>
    <span class="chip chip-info">⏱ {run["started_at"][11:19]}</span>
    <span class="chip chip-info">{run["n_events"]} events</span>
    <span class="chip chip-crit">{run["n_anomalies"]} anomalies</span>
    {inc_links}
  </div>
  <div class="stage-chain">{pills}</div>
</div>""", unsafe_allow_html=True)

    # expandable outputs per agent
    captions = []
    for s in run["steps"]:
        agent, stage, out = s["agent"], s["stage"], s.get("output") or {}
        ts = s["at"][11:19]
        if agent == "engine" and stage == "REQUESTS_RECEIVED":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="agent-eng">ENGINE</span> '
                f'received {out.get("ingested")} incoming requests')
            captions.append((f"{AGENT_ICON[agent]} Engine — {stage}", out))
        elif agent == "engine" and stage == "ML_ANOMALY_DETECTION":
            top = out.get("top_scores") or []
            top_txt = ", ".join(f"#{t.get('event')}→{t.get('score')}" for t in top)
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="agent-eng">IFOREST</span> '
                f'{out.get("anomalies")}/{out.get("of")} anomalous '
                f'(top: {top_txt})')
            captions.append((f"🧠 Isolation Forest — {out.get('anomalies')} anomalies", out))
        elif agent == "detective":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="agent-det">DETECTIVE</span> '
                f'{out.get("category")} sev={out.get("severity")} '
                f'conf={out.get("confidence")} → incident {out.get("incident")}')
            captions.append((f"🕵️ Detective — {out.get('category')} "
                             f"({out.get('severity')})", out))
        elif agent == "lawyer":
            for d in out.get("decisions", []):
                cls = {"ALLOW": "chip-allow", "REQUIRE_APPROVAL": "chip-approval",
                       "DENY": "chip-deny"}.get(d["decision"], "chip-info")
                terminal_lines.append(
                    f'<span class="t">[{ts}]</span> <span class="agent-law">LAWYER</span> '
                    f'{d["action"]} on {d["target"]} → '
                    f'<{d["decision"]}> (evidence {d["evidence"]})')
            captions.append(("⚖️ Lawyer — compliance decisions", out))
        elif agent == "approval":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="agent-app">GATE</span> '
                'ALLOW→simulated · REQUIRE_APPROVAL→awaiting human')
            captions.append(("🚨 Response gate", out))
        elif agent == "scribe":
            terminal_lines.append(
                f'<span class="t">[{ts}]</span> <span class="agent-scr">SCRIBE</span> '
                f'playbook {out.get("playbook")} + PDF report')
            captions.append((f"📝 Scribe — {out.get('playbook')}", out))

    if captions:
        cols = st.columns(min(len(captions), 3))
        for i, (title, out) in enumerate(captions):
            with cols[i % 3]:
                with st.expander(title):
                    st.json(out)

# ── Agent terminal ───────────────────────────────────────────────────────────
st.markdown('<div class="sec"><div class="bar"></div>'
            '<h3>Agent activity terminal</h3></div>', unsafe_allow_html=True)
if terminal_lines:
    st.markdown('<div class="terminal">' + "<br/>".join(terminal_lines) + "</div>",
                unsafe_allow_html=True)
else:
    st.info("No cycles yet — start the engine from the sidebar. The engine "
            "runs the full pipeline autonomously every cycle.")

st.markdown("---")
st.caption("Autonomous mode: analysis, investigation, compliance evaluation and "
           "playbook generation run without user input. Only impactful response "
           "actions require a human decision (Response Center page).")

if auto_refresh:
    import time as _t
    _t.sleep(refresh)
    st.rerun()
