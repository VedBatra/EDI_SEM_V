"""Page: Response Center — approvals & simulated execution."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Response Center", page_icon="🚨", layout="wide")
st.title("🚨 Response Center")
st.warning("SIMULATION MODE — no real banking infrastructure is modified. "
           "All executions are simulated and audit-logged.")


def call(method, path, json_body=None, params=None):
    r = httpx.request(method, f"{API}{path}", json=json_body, params=params,
                      timeout=60, trust_env=False)
    if r.status_code >= 400:
        st.error(f"{r.status_code}: {r.text}")
        return None
    return r.json()


approvals = call("GET", "/api/approvals")
if not approvals:
    st.info("No proposed actions yet. Run the agent pipeline first.")
    st.stop()

df = pd.DataFrame(approvals)
status_icon = {"PENDING": "🟡", "APPROVED": "🟢", "REJECTED": "🔴"}
exec_icon = {"AWAITING_APPROVAL": "⏸", "SIMULATED": "✅",
             "CANCELLED": "🚫", "PROPOSED": "📝"}
st.dataframe(
    df[["action_id", "action_type", "target", "status", "execution_status",
        "decided_by"]].assign(
        status=df["status"].map(status_icon),
        execution=df["execution_status"].map(exec_icon)),
    use_container_width=True)

pending = df[df.status == "PENDING"]
if not pending.empty:
    st.subheader("Pending human approvals")
    for _, row in pending.iterrows():
        with st.container(border=True):
            st.markdown(f"**{row['action_id']}** — {row['action_type']} on "
                        f"`{row['target']}`")
            st.markdown(f"*{row['justification']}*")
            c1, c2 = st.columns(2)
            if c1.button("✅ Approve (simulate)", key=f"ok-{row['action_id']}"):
                res = call("POST", "/api/approvals/decide",
                           {"action_id": row["action_id"], "approve": True,
                            "decided_by": "soc-lead"})
                if res:
                    st.success(f"Simulated: {res['execution_status']}")
                    st.rerun()
            if c2.button("❌ Reject", key=f"no-{row['action_id']}"):
                res = call("POST", "/api/approvals/decide",
                           {"action_id": row["action_id"], "approve": False,
                            "decided_by": "soc-lead"})
                if res:
                    st.info(f"Rejected: {res['status']}")
                    st.rerun()

st.subheader("Simulated execution results")
done = df[df.execution_status == "SIMULATED"]
for _, row in done.iterrows():
    with st.expander(f"{row['action_id']} — {row['action_type']} on {row['target']}"):
        st.json(row["execution_result"] or {})
