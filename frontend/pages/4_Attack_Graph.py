"""Page: Attack Graph (interactive Plotly, built from DB incident data)."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Attack Graph", page_icon="🕸️", layout="wide")
st.title("🕸️ Attack Relationship Graph")


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=60, trust_env=False)
    r.raise_for_status()
    return r.json()


incidents = get("/api/incidents", {"limit": 50})
if not incidents:
    st.info("No incidents to graph yet.")
    st.stop()

uid = st.selectbox("Incident",
                   [f"{i['incident_uid']} — {i['attack_category']}"
                    for i in incidents])
inc_uid = uid.split(" — ")[0]
g = get(f"/api/incidents/{inc_uid}/attack-graph")

nodes = g["nodes"]
edges = g["edges"]

st.markdown(f"**{len(nodes)} nodes / {len(edges)} edges** — built from the "
            "incident's actual linked events.")

fig = go.Figure()
xs, ys, labels, texts = [], [], [], []
import networkx as nx
G = nx.DiGraph()
for e in edges:
    G.add_edge(e["source"], e["target"], weight=e["weight"],
               categories=set(e["categories"]))
for n in nodes:
    G.add_node(n["id"], **{k: v for k, v in n.items() if k != "id"})
pos = nx.spring_layout(G, seed=42, k=1.1)

for e in edges:
    x0, y0 = pos[e["source"]]
    x1, y1 = pos[e["target"]]
    fig.add_trace(go.Scatter(
        x=[x0, x1, None], y=[y0, y1, None], mode="lines",
        line=dict(width=min(1 + e["weight"] / 8, 6)),
        hovertext=f"{e['source']} → {e['target']} ({e['weight']} events)",
        hoverinfo="text", showlegend=False))

for n in nodes:
    x, y = pos[n["id"]]
    symbol = ({"attacker": "triangle-down", "user": "circle",
               "host": "square", "process": "diamond"}
              .get(n.get("kind"), "square"))
    size = {"CRITICAL": 26, "HIGH": 19, "MEDIUM": 14}.get(n.get("criticality", "?"), 12)
    fig.add_trace(go.Scatter(
        x=[x], y=[y], mode="markers+text", text=[n["id"]], textposition="top center",
        marker=dict(symbol=symbol, size=size,
                    color="#c0392b" if n.get("criticality") == "CRITICAL" else "#2980b9"),
        hovertext=f"{n['id']}<br>zone={n.get('zone')}<br>criticality={n.get('criticality')}",
        hoverinfo="text", showlegend=False))

fig.update_layout(height=640, margin=dict(l=10, r=10, t=30, b=10),
                  title=f"Attack graph — {inc_uid}")
st.plotly_chart(fig, use_container_width=True)

st.subheader("Blast radius")
br = g["blast_radius"]
c1, c2 = st.columns(2)
c1.metric("Critical assets reachable",
          f"{len(br['critical_reachable'])}/{len(br['critical_assets'])}")
c2.metric("Total reachable hosts", br["total_reachable_hosts"])
st.json(br)

st.dataframe(pd.DataFrame(edges), use_container_width=True)
