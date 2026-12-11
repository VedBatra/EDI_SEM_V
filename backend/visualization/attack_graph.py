"""Attack relationship graphs from REAL incident data (NetworkX + Plotly).

Nodes: attacker IPs, hosts (with criticality), users. Edges: event flows
between them, colored by attack category. Built only from DB rows linked to
the incident; no hardcoded example data.
"""
from __future__ import annotations

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database.models import Asset, Incident, SecurityEvent

CATEGORY_COLORS = {
    "BRUTE_FORCE": "#e74c3c", "UNAUTHORIZED_ACCESS": "#9b59b6",
    "PRIVILEGE_ESCALATION": "#c0392b", "LATERAL_MOVEMENT": "#e67e22",
    "DATA_EXFILTRATION": "#8e44ad", "DOS": "#d35400",
    "PORT_SCAN": "#f39c12", "SUSPICIOUS_PROCESS": "#16a085",
    "FAILED_LOGIN": "#95a5a6", "NORMAL": "#2ecc71",
}


def build_graph(db: Session, incident: Incident) -> nx.DiGraph:
    events = db.execute(
        select(SecurityEvent).where(SecurityEvent.id.in_(incident.event_ids or []))
    ).scalars().all()
    assets = {a.hostname: a for a in db.query(Asset).all()}

    G = nx.DiGraph()
    for e in events:
        # node: attacker / external
        if e.src_ip.startswith(("203.", "198.")):
            src = f"ATTACKER {e.src_ip}"
            G.add_node(src, kind="attacker", label=src,
                       ip=e.src_ip, criticality="n/a", zone="EXTERNAL")
        else:
            src = e.src_hostname
            a = assets.get(src)
            G.add_node(src, kind="host", label=src,
                       ip=e.src_ip, criticality=a.criticality if a else "?",
                       zone=a.network_zone if a else "?")
        dst = e.dst_hostname
        a = assets.get(dst)
        G.add_node(dst, kind="host", label=dst, ip=e.dst_ip,
                   criticality=a.criticality if a else "?",
                   zone=a.network_zone if a else "?")
        if e.src_hostname == e.dst_hostname:
            G.nodes[dst]["kind"] = "process"
        if G.has_edge(src, dst):
            G[src][dst]["weight"] += 1
            G[src][dst]["categories"].add(e.attack_category)
        else:
            G.add_edge(src, dst, weight=1,
                       categories={e.attack_category},
                       category=e.attack_category)
    # users
    for u in incident.affected_users or []:
        G.add_node(f"USER {u}", kind="user", label=u, criticality="n/a", zone="-")
    return G


def graph_to_plotly(G: nx.DiGraph, title: str = "Attack Graph"):
    """Plotly figure (works inside Streamlit)."""
    import plotly.graph_objects as go

    pos = nx.spring_layout(G, seed=42, k=0.9)
    kind_shapes = {"attacker": "triangle-down", "host": "square",
                   "user": "circle", "process": "diamond"}
    edge_traces = []
    for u, v, d in G.edges(data=True):
        x0, y0 = pos[u]; x1, y1 = pos[v]
        color = CATEGORY_COLORS.get(next(iter(d["categories"])), "#95a5a6")
        edge_traces.append(go.Scatter(
            x=[x0, x1, None], y=[y0, y1, None],
            mode="lines", line=dict(width=min(1 + d["weight"] / 10, 6), color=color),
            hoverinfo="text",
            text=f"{u} -> {v} ({d['weight']} events: {', '.join(sorted(d['categories']))})",
            showlegend=False))
    node_x, node_y, texts, symbols, sizes = [], [], [], [], []
    for n, d in G.nodes(data=True):
        x, y = pos[n]
        node_x.append(x); node_y.append(y)
        symbols.append(kind_shapes.get(d.get("kind", "host"), "square"))
        crit = d.get("criticality", "?")
        sizes.append({"CRITICAL": 22, "HIGH": 16, "MEDIUM": 12}.get(crit, 10))
        texts.append(f"{d.get('label', n)}<br>kind={d.get('kind')}<br>ip={d.get('ip','')}<br>criticality={crit}")
    node_trace = go.Scatter(
        x=node_x, y=node_y, mode="markers", hoverinfo="text", text=texts,
        marker=dict(symbol=symbols, size=sizes, color="#3498db",
                    line=dict(width=1, color="#2c3e50")),
        showlegend=False)
    fig = go.Figure(data=edge_traces + [node_trace])
    fig.update_layout(title=title, showlegend=False, margin=dict(l=20, r=20, t=40, b=20),
                      xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                      yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                      height=620)
    return fig


def blast_radius(G: nx.DiGraph) -> dict:
    """Potentially reachable critical assets from attacker nodes."""
    attackers = [n for n, d in G.nodes(data=True) if d.get("kind") == "attacker"]
    critical = [n for n, d in G.nodes(data=True)
                if d.get("criticality") == "CRITICAL"]
    reachable = set()
    for a in attackers:
        reachable |= nx.descendants(G, a)
    return {
        "attacker_nodes": attackers,
        "critical_assets": critical,
        "critical_reachable": sorted(reachable & set(critical)),
        "total_reachable_hosts": len(reachable),
    }
