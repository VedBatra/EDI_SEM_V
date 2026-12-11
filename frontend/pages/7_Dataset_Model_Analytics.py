"""Page: Dataset & Model Analytics — styled."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from theme import apply, hero, section, kpi_row, chips_row, plotly_dark  # noqa: E402

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Analytics", page_icon="📊", layout="wide")
apply()
hero("📊 Dataset & Model Analytics",
     "Measured evaluation only — every number is computed from actual "
     "predictions, never hardcoded",
     chips=[("IFOREST · UNSUPERVISED", "ch-vio"), ("SCENARIO-SAFE SPLITS", "ch-info")])

st.cache_data.clear()


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=60, trust_env=False)
    r.raise_for_status()
    return r.json()


stats = get("/api/stats")
dist = stats["attack_distribution"]
kpi_row([("📡", "total events", f"{stats['total_events']:,}", "c-cyan"),
         ("⚔️", "attack events", f"{sum(dist.values()):,}", "c-red"),
         ("🧠", "scored anomalies", f"{stats['total_anomalies']:,}", "c-amber"),
         ("🗂️", "incidents", str(stats["total_incidents"]), "c-violet")], cols=4)

section("Attack category distribution", "synthetic ground truth")
fig = px.bar(x=list(dist.keys()), y=list(dist.values()),
             color=list(dist.values()), color_continuous_scale="Turbo")
fig.update_layout(height=360, xaxis_tickangle=-20)
st.plotly_chart(plotly_dark(fig), use_container_width=True)

section("Model evaluation", "Isolation Forest on the held-out test split")
try:
    m = get("/api/ops/model-metrics")
    kpi_row([("🎯", "F1-score", str(m["f1"]), "c-cyan"),
             ("🛡️", "precision", str(m["precision"]), "c-violet"),
             ("📡", "recall", str(m["recall"]), "c-amber"),
             ("📈", "ROC-AUC", str(m["roc_auc"]), "c-green"),
             ("🚫", "false-positive rate", str(m["false_positive_rate"]), "c-red")],
            cols=5)

    cm = m["confusion_matrix"]
    z = [[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]]
    fig = go.Figure(go.Heatmap(
        z=z, x=["pred normal", "pred anomalous"],
        y=["actual normal", "actual attack"],
        text=z, texttemplate="%{text}", colorscale="Teal",
        xgap=6, ygap=6))
    fig.update_layout(height=420)
    st.plotly_chart(plotly_dark(fig), use_container_width=True)

    chips_row([(f"threshold {m.get('threshold')}", "ch-info"),
               (f"test rows {m.get('n_test')}", "ch-vio"),
               (f"train rows {m.get('n_train')}", "ch-allow")])
    st.caption("Unsupervised anomaly detection scored against ground-truth "
               "synthetic labels, threshold tuned on the validation split. "
               "Anomaly detection ≠ attack classification.")
    with st.expander("Raw metrics JSON"):
        st.json(m)
except Exception:
    st.warning("Model metrics not available — run the detection training.")

with st.expander("Detection feature list (20 engineered features)"):
    st.markdown("src_port_bucket · dst_port_well_known · dst_port_bucket · "
                "protocol_code · event_type_code · auth_status_code · "
                "failed_login_count/log · request_count/log · "
                "data_transferred_mb/log · is_external_src · is_internal_dst · "
                "src/dst_zone_code · hour_of_day · is_after_hours · "
                "is_local_process · port_rarity")
