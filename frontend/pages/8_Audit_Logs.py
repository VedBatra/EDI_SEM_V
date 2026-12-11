"""Page: Audit Logs — styled."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, section, kpi_row, chips_row  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Audit Logs", page_icon="📜", layout="wide")
apply()
hero("📜 Audit Logs",
     "Complete, tamper-evident action history — engine cycles, agent "
     "decisions, human approvals, simulated executions",
     chips=[("FULL CHAIN OF CUSTODY", "ch-allow")])

st.cache_data.clear()


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=60, trust_env=False)
    r.raise_for_status()
    return r.json()


with st.sidebar:
    st.markdown('<div class="brand-mini">SentinelBank SOC</div>', unsafe_allow_html=True)
    st.header("🔎 Search")
    actor = st.text_input("Actor contains", "")
    q = st.text_input("Full-text", "")
    limit = st.slider("Rows", 50, 1000, 200)

params = {"limit": limit}
if actor:
    params["actor"] = actor
logs = get("/api/audit-logs", params)
if q:
    logs = [r for r in logs if q.lower() in json.dumps(r).lower()]

kpi_row([("📜", "rows shown", str(len(logs)), "c-cyan"),
         ("🤖", "engine cycles",
          str(sum(1 for r in logs if r["action"] == "AUTONOMOUS_CYCLE_COMPLETE")),
          "c-green"),
         ("🧪", "simulated executions",
          str(sum(1 for r in logs if r["action"] == "SIMULATED_RESPONSE_EXECUTED")),
          "c-amber"),
         ("👤", "human decisions",
          str(sum(1 for r in logs if r["action"] == "APPROVAL_DECISION")), "c-violet")],
        cols=4)

section("Audit trail")
if logs:
    df = pd.DataFrame(logs)
    icon = {"SUCCESS": "✅", "DENIED": "🚫", "FAILURE": "❌"}
    st.dataframe(df[["created_at", "actor", "action", "entity_type",
                      "entity_id", "outcome"]].assign(
        outcome=df["outcome"].map(lambda o: icon.get(o) or o)),
        use_container_width=True, height=560)
    sel = st.selectbox("Inspect row", range(len(df)),
                       format_func=lambda i: f"{df.iloc[i]['action']} — "
                       f"{df.iloc[i]['entity_id']}")
    row = df.iloc[sel]
    chips_row([(row["actor"], "ch-info"), (row["entity_type"], "ch-vio")])
    st.json(row["details"])
    st.download_button("⬇️ Export audit (CSV)", df.to_csv(index=False),
                       "audit_logs.csv", "text/csv")
else:
    st.info("No audit rows matched.")
