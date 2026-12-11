"""Page: Attack Graph — styled interactive visualization."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import networkx as nx
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, section, kpi_row, chips_row, plotly_dark  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Attack Graph", page_icon="🕸️", layout="wide")
apply()
hero("🕸️ Attack Relationship Graph",
     "Built from the incident's actual linked events — attackers, hosts, "
     "lateral movement and blast radius",
     chips=[("DB-BACKED GRAPH", "ch-info")])


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=60, trust_env=False)
    r.raise_for_status()
    return r.json()


incidents = get("/api/incidents", {"limit": 50})
if not incidents:
    st.info("No incidents to graph yet.")
    st.stop()

uid = st.selectbox("Incident",
                   [f"{i['incident_uid']} — {i['attack_category']} "
                    f"[{i['severity']}]" for i in incidents])
inc_uid = uid.split(" — ")[0]
g = get(f"/api/incidents/{inc_uid}/attack-graph")
nodes, edges = g["nodes"], g["edges"]

kpi_row([("🔵", "graph nodes", str(len(nodes)), "c-cyan"),
         ("🔗", "directed edges", str(len(edges)), "c-violet"),
         ("💥", "critical reachable",
          f"{len(g['blast_radius']['critical_reachable'])}/"
          f"{len(g['blast_radius']['critical_assets'])}", "c-red"),
         ("🌐", "total reachable hosts",
          str(g["blast_radius"]["total_reachable_hosts"]), "c-amber")], cols=4)

G = nx.DiGraph()
for e in edges:
    G.add_edge(e["source"], e["target"], weight=e["weight"],
               categories=set(e["categories"]))
for n in nodes:
    G.add_node(n["id"], **{k: v for k, v in n.items() if k != "id"})
pos = nx.spring_layout(G, seed=42, k=1.1)

fig = go.Figure()
for e in edges:
    x0, y0 = pos[e["source"]]
    x1, y1 = pos[e["target"]]
    fig.add_trace(go.Scatter(
        x=[x0, x1, None], y=[y0, y1, None], mode="lines",
        line=dict(width=min(1 + e["weight"] / 8, 7),
                 color="rgba(167,139,250,.55)"),
        hovertext=f"{e['source']} → {e['target']} · {e['weight']} events",
        hoverinfo="text", showlegend=False))

SYMBOLS = {"attacker": "triangle-down", "user": "circle",
           "host": "square", "process": "diamond"}
for n in nodes:
    x, y = pos[n["id"]]
    crit = n.get("criticality") == "CRITICAL"
    fig.add_trace(go.Scatter(
        x=[x], y=[y], mode="markers+text", text=[n["id"]],
        textposition="top center", textfont=dict(color="#e6edf7", size=11),
        marker=dict(symbol=SYMBOLS.get(n.get("kind"), "square"),
                    size=30 if crit else 22,
                    color="#fb7185" if crit else "#22d3ee",
                    line=dict(width=1, color="#070b14")),
        hovertext=(f"{n['id']}<br>kind={n.get('kind')}<br>"
                   f"zone={n.get('zone')}<br>criticality={n.get('criticality')}"),
        hoverinfo="text", showlegend=False))

fig.update_layout(height=660, title="")
st.plotly_chart(plotly_dark(fig), use_container_width=True)

section("Blast radius", "reachable assets from attacker nodes")
br = g["blast_radius"]
chips_row([("attacker · " + a, "ch-deny") for a in br["attacker_nodes"]]
          + [("critical asset · " + c, "ch-crit")
             for c in br["critical_reachable"]]
          + [("critical asset · " + c, "ch-allow")
             for c in br["critical_assets"]
             if c not in br["critical_reachable"]])
st.json(br)

section("Edge ledger")
st.dataframe(pd.DataFrame(edges), use_container_width=True, height=260)
