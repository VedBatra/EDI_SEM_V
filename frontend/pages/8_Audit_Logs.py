"""Page: Audit Logs."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Audit Logs", page_icon="📜", layout="wide")
st.title("📜 Audit Logs")


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=60, trust_env=False)
    r.raise_for_status()
    return r.json()


with st.sidebar:
    actor = st.text_input("Filter by actor (contains)", "")
    q = st.text_input("Full-text search", "")
    limit = st.slider("Rows", 50, 1000, 200)

params = {"limit": limit}
if actor:
    params["actor"] = actor
logs = get("/api/audit-logs", params)
if q:
    q_lower = q.lower()
    import json as _json
    logs = [r for r in logs if q_lower in _json.dumps(r).lower()]

st.markdown(f"**{len(logs)} audit rows**")
if logs:
    df = pd.DataFrame(logs)
    icon = {"SUCCESS": "✅", "DENIED": "🚫", "FAILURE": "❌"}.get
    st.dataframe(df[["created_at", "actor", "action", "entity_type",
                      "entity_id", "outcome"]].assign(
        outcome=df["outcome"].map(lambda o: icon(o) or o)),
        use_container_width=True, height=560)
    sel = st.selectbox("Inspect row", range(len(df)),
                       format_func=lambda i: f"{df.iloc[i]['action']} — "
                       f"{df.iloc[i]['entity_id']}")
    st.json(df.iloc[sel]["details"])
    st.download_button("Export audit (CSV)", df.to_csv(index=False),
                       "audit_logs.csv", "text/csv")
else:
    st.info("No audit rows matched.")
