"""Page: Response Center — approvals & simulated execution (styled)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, section, kpi_row, chips_row  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Response Center", page_icon="🚨", layout="wide")
apply()
hero("🚨 Response Center",
     "Proposed actions → compliance verdict → human gate → simulated execution",
     chips=[("SIMULATION MODE — no real infrastructure", "ch-warn")])

st.cache_data.clear()


def call(method, path, json_body=None, params=None):
    r = httpx.request(method, f"{API}{path}", json=json_body, params=params,
                      timeout=60, trust_env=False)
    if r.status_code >= 400:
        st.error(f"{r.status_code}: {r.text[:200]}")
        return None
    return r.json()


approvals = call("GET", "/api/approvals")
if not approvals:
    st.info("No proposed actions yet — the engine files them each cycle.")
    st.stop()

df = pd.DataFrame(approvals)
kpi_row([("📨", "proposed actions", str(len(df)), "c-cyan"),
         ("⏳", "awaiting you", str((df.status == "PENDING").sum()), "c-amber"),
         ("✅", "simulated", str((df.execution_status == "SIMULATED").sum()), "c-green"),
         ("🚫", "rejected/cancelled",
          str(df.execution_status.isin(["CANCELLED"]).sum()), "c-red")], cols=4)

section("Action register")
st.dataframe(df[["action_id", "action_type", "target", "status",
                 "execution_status", "decided_by"]], use_container_width=True,
            height=300)

pending = df[df.status == "PENDING"]
if not pending.empty:
    section("⏳ Pending human approvals", "your call — approve to simulate")
    for _, row in pending.iterrows():
        with st.container(border=True):
            chips_row([(row["action_type"], "ch-crit"),
                       (f"target · {row['target']}", "ch-info")])
            st.markdown(f"*{row['justification'][:220]}*")
            c1, c2 = st.columns(2)
            if c1.button(f"✅ Approve — simulate {row['action_id'][-6:]}",
                         key=f"ok-{row['action_id']}", type="primary"):
                res = call("POST", "/api/approvals/decide",
                           {"action_id": row["action_id"], "approve": True,
                            "decided_by": "soc-lead"})
                if res:
                    st.success(f"Executed in simulation: {res['execution_status']}")
                    st.rerun()
            if c2.button(f"❌ Reject {row['action_id'][-6:]}",
                         key=f"no-{row['action_id']}"):
                res = call("POST", "/api/approvals/decide",
                           {"action_id": row["action_id"], "approve": False,
                            "decided_by": "soc-lead"})
                if res:
                    st.info(f"Rejected: {res['status']}")
                    st.rerun()

section("🧪 Simulated execution results")
done = df[df.execution_status == "SIMULATED"]
for _, row in done.tail(8).iterrows():
    with st.expander(f"✅ {row['action_id']} — {row['action_type']} on {row['target']}"):
        st.json(row["execution_result"] or {})
