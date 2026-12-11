"""Page: Compliance Center — styled policy KB, RAG search, decisions."""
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
st.set_page_config(page_title="Compliance", page_icon="⚖️", layout="wide")
apply()
hero("⚖️ Compliance Center",
     "RAG over the local policy knowledge base — educational summaries of "
     "public standards; not legally certified compliance",
     chips=[("ChromaDB + MiniLM", "ch-vio"), ("6 policy sources", "ch-info")])

st.cache_data.clear()


def call(method, path, params=None):
    r = httpx.request(method, f"{API}{path}", params=params, timeout=60,
                      trust_env=False)
    r.raise_for_status()
    return r.json()


docs = call("GET", "/api/compliance/policy-documents")
decisions = call("GET", "/api/compliance/decisions", {"limit": 100})
allow = sum(1 for d in decisions if d["decision"] == "ALLOW")
appr = sum(1 for d in decisions if d["decision"] == "REQUIRE_APPROVAL")
deny = sum(1 for d in decisions if d["decision"] == "DENY")
kpi_row([("📚", "policy documents", str(len(docs)), "c-violet"),
         ("🟢", "ALLOW", str(allow), "c-green"),
         ("🟡", "REQUIRE APPROVAL", str(appr), "c-amber"),
         ("🔴", "DENY", str(deny), "c-red")], cols=4)

section("Policy knowledge base", "titles · versions · source URLs")
st.dataframe(pd.DataFrame(docs), use_container_width=True, height=240)

q = st.text_input("🔎 Policy search (RAG)",
                  "Is host isolation allowed during an incident?")
if q:
    hits = call("GET", "/api/compliance/policy-search", {"q": q, "top_k": 5})
    section("Retrieved sections", "ranked by MiniLM similarity")
    for i, h in enumerate(hits, 1):
        with st.expander(f"{i}. {h['doc_title']} :: {h['heading']} "
                         f"(score {h['score']:.2f})"):
            st.markdown(h["snippet"])
            chips_row([(f"version {h.get('version')}", "ch-info"),
                       (h.get("source_url") or "internal", "ch-vio")])

section("Decision history", "every verdict with policy anchors")
if decisions:
    ddf = pd.DataFrame(decisions)
    icon = {"ALLOW": "🟢", "DENY": "🔴", "REQUIRE_APPROVAL": "🟡"}
    st.dataframe(ddf[["decision", "proposed_action", "risk_level",
                      "evidence_count", "created_at"]].assign(
        decision=ddf["decision"].map(icon) + " " + ddf["decision"]),
        use_container_width=True, height=340)
    sel = st.selectbox("Inspect decision", range(len(ddf)),
                       format_func=lambda i: f"{ddf.iloc[i]['decision']} — "
                       f"{ddf.iloc[i]['proposed_action'][:60]}")
    row = ddf.iloc[sel]
    with st.expander("Reason & retrieved references"):
        st.markdown(row["reason"])
        st.json(row["retrieved_references"])
