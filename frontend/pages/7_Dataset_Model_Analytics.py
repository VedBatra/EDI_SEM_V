"""Page: Dataset & Model Analytics."""
from __future__ import annotations

import os

import httpx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Analytics", page_icon="📊", layout="wide")
st.title("📊 Dataset & Model Analytics")


def get(path, params=None):
    r = httpx.get(f"{API}{path}", params=params, timeout=60, trust_env=False)
    r.raise_for_status()
    return r.json()


st.subheader("Dataset statistics")
stats = get("/api/stats")
c1, c2, c3 = st.columns(3)
c1.metric("Total events (DB)", f"{stats['total_events']:,}")
c2.metric("Attack events", f"{sum(stats['attack_distribution'].values()):,}")
c3.metric("Scored anomalies", f"{stats['total_anomalies']:,}")

dist = stats["attack_distribution"]
fig = px.bar(x=list(dist.keys()), y=list(dist.values()),
             labels={"x": "attack category", "y": "events"},
             color=list(dist.values()))
st.plotly_chart(fig, use_container_width=True)

st.subheader("Model evaluation (Isolation Forest, test split)")
try:
    m = get("/api/ops/model-metrics")
    left, right = st.columns(2)
    left.metric("F1-score", m["f1"])
    left.metric("Precision", m["precision"])
    left.metric("Recall", m["recall"])
    right.metric("Accuracy", m["accuracy"])
    right.metric("ROC-AUC", m["roc_auc"])
    right.metric("False positive rate", m["false_positive_rate"])

    cm = m["confusion_matrix"]
    fig = go.Figure(go.Heatmap(
        z=[[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]],
        x=["Predicted normal", "Predicted anomalous"],
        y=["Actual normal", "Actual attack"],
        text=[[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]],
        texttemplate="%{text}", colorscale="Blues"))
    fig.update_layout(height=420)
    st.plotly_chart(fig, use_container_width=True)

    st.markdown("**Evaluation basis:** unsupervised anomaly detection "
                "scored against ground-truth synthetic labels; threshold "
                f"{m.get('threshold')} tuned on the validation split. "
                "Anomaly detection ≠ attack classification.")
    st.json(m)
except Exception:
    st.warning("Model metrics not available — run the detection training.")

with st.expander("Feature list (detection engine)"):
    st.markdown("""
src_port_bucket, dst_port_well_known, dst_port_bucket, protocol_code,
event_type_code, auth_status_code, failed_login_count, failed_login_log,
request_count, request_count_log, data_transferred_mb, data_mb_log,
is_external_src, is_internal_dst, src_zone_code, dst_zone_code,
hour_of_day, is_after_hours, is_local_process, port_rarity
""")
