"""Page: Compliance Center — policy KB, search, decisions."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Compliance", page_icon="⚖️", layout="wide")
st.title("⚖️ Compliance Center")
st.caption("Educational policy summaries, publicly available sources. "
           "This system does NOT provide legally certified compliance.")


def call(method, path, params=None):
    r = httpx.request(method, f"{API}{path}", params=params, timeout=60,
                      trust_env=False)
    r.raise_for_status()
    return r.json()


st.subheader("Policy knowledge base")
docs = call("GET", "/api/compliance/policy-documents")
st.dataframe(pd.DataFrame(docs), use_container_width=True)

q = st.text_input("Policy search (RAG over ChromaDB + MiniLM embeddings)",
                 "Is host isolation allowed during an incident?")
if q:
    hits = call("GET", "/api/compliance/policy-search", {"q": q, "top_k": 5})
    for h in hits:
        with st.expander(f"{h['doc_title']} :: {h['heading']} "
                         f"(score {h['score']:.2f})"):
            st.markdown(h["snippet"])
            if h.get("source_url"):
                st.markdown(f"Source: {h['source_url']} · version {h.get('version')}")

st.subheader("Compliance decision history")
decisions = call("GET", "/api/compliance/decisions", {"limit": 100})
if decisions:
    ddf = pd.DataFrame(decisions)
    icon = {"ALLOW": "🟢", "DENY": "🔴", "REQUIRE_APPROVAL": "🟡"}
    st.dataframe(ddf[["decision", "proposed_action", "risk_level",
                      "evidence_count", "created_at"]].assign(
        decision=ddf["decision"].map(icon)),
        use_container_width=True)
    sel = st.selectbox("Inspect decision", range(len(ddf)),
                       format_func=lambda i: f"{ddf.iloc[i]['decision']} — "
                       f"{ddf.iloc[i]['proposed_action'][:60]}")
    row = ddf.iloc[sel]
    with st.expander("Full reason & references"):
        st.markdown(row["reason"])
        st.json(row["retrieved_references"])
