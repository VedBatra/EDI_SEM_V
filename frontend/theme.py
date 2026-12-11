"""Shared enterprise Dark-SOC design system and UI helpers for SentinelBank SOC."""
from __future__ import annotations

import html
import os

import httpx
import streamlit as st

API = os.environ.get("CDA_API_URL", "http://127.0.0.1:8000")

# Consistent dark Plotly styling used across all charts
PLOTLY_DARK = {
    "paper_bgcolor": "rgba(0,0,0,0)",
    "plot_bgcolor": "rgba(10, 15, 30, 0.45)",
    "font": {"family": "Inter, sans-serif", "color": "#94a3b8", "size": 12},
    "hoverlabel": {
        "bgcolor": "#0f172a",
        "bordercolor": "#38bdf8",
        "font": {"family": "JetBrains Mono, monospace", "color": "#f1f5f9", "size": 12},
    },
    "legend": {
        "bgcolor": "rgba(15, 23, 42, 0.6)",
        "bordercolor": "rgba(148, 163, 184, 0.15)",
        "borderwidth": 1,
        "font": {"color": "#cbd5e1", "size": 11},
    },
}

CYBER_PALETTE = [
    "#00e5ff",  # cyan
    "#8b5cf6",  # violet
    "#f43f5e",  # crimson
    "#f59e0b",  # amber
    "#10b981",  # emerald
    "#3b82f6",  # blue
    "#ec4899",  # pink
    "#14b8a6",  # teal
    "#f97316",  # orange
    "#6366f1",  # indigo
]

SEVERITY_COLORS = {
    "CRITICAL": "#ff2d75",
    "HIGH": "#ffb020",
    "MEDIUM": "#00e5ff",
    "LOW": "#2dd4a0",
}

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

:root {
  --bg-base: #060913;
  --bg-surface: rgba(15, 23, 42, 0.72);
  --bg-surface-hover: rgba(20, 30, 54, 0.88);
  --border-subtle: rgba(148, 163, 184, 0.14);
  --border-accent: rgba(0, 229, 255, 0.32);
  --text-primary: #f1f5f9;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --accent-cyan: #00e5ff;
  --accent-violet: #8b5cf6;
  --accent-green: #2dd4a0;
  --accent-amber: #ffb020;
  --accent-red: #ff2d75;
}

html, body, .stApp {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;
  color: var(--text-primary);
}

.stApp {
  background:
    radial-gradient(900px 520px at 88% -8%, rgba(0, 229, 255, 0.11) 0%, transparent 60%),
    radial-gradient(760px 480px at 10% 10%, rgba(124, 58, 237, 0.10) 0%, transparent 62%),
    linear-gradient(180deg, #070b17 0%, #050811 100%) !important;
}

/* Main container spacing */
.block-container {
  padding-top: 1.5rem !important;
  padding-bottom: 2.5rem !important;
  max-width: 1440px;
}

/* Sidebar styling */
section[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #080d1c 0%, #060913 100%) !important;
  border-right: 1px solid rgba(56, 189, 248, 0.14) !important;
}
section[data-testid="stSidebar"] .stMarkdown hr {
  border-color: rgba(148, 163, 184, 0.12);
}

/* Sidebar brand header */
.sb-brand {
  background: linear-gradient(135deg, rgba(0, 229, 255, 0.10), rgba(139, 92, 246, 0.12));
  border: 1px solid rgba(0, 229, 255, 0.22);
  border-radius: 14px;
  padding: 12px 14px;
  margin-bottom: 12px;
}
.sb-brand .sb-title {
  font-size: 0.96rem;
  font-weight: 800;
  letter-spacing: 0.3px;
  color: #f8fafc;
  display: flex;
  align-items: center;
  gap: 8px;
}
.sb-brand .sb-sub {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.68rem;
  color: #7dd3fc;
  margin-top: 4px;
  letter-spacing: 0.4px;
}

/* Hero Banner */
.hero {
  position: relative;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
  background: linear-gradient(135deg, rgba(15, 23, 42, 0.92) 0%, rgba(17, 24, 39, 0.78) 60%, rgba(30, 27, 75, 0.55) 100%);
  border: 1px solid rgba(0, 229, 255, 0.24);
  border-radius: 18px;
  padding: 20px 26px;
  margin-bottom: 16px;
  box-shadow:
    0 12px 36px rgba(0, 0, 0, 0.45),
    0 0 40px rgba(0, 229, 255, 0.06),
    inset 0 1px 0 rgba(255, 255, 255, 0.08);
  overflow: hidden;
}
.hero::before {
  content: "";
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 2px;
  background: linear-gradient(90deg, transparent, #00e5ff, #8b5cf6, #ff2d75, transparent);
  opacity: 0.85;
}
.hero-left { flex: 1 1 520px; }
.hero-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.hero h1 {
  background: linear-gradient(95deg, #f8fafc 0%, #7dd3fc 45%, #c4b5fd 100%);
  -webkit-background-clip: text;
  background-clip: text;
  color: transparent;
  font-size: 1.85rem;
  font-weight: 800;
  margin: 0;
  letter-spacing: -0.02em;
  line-height: 1.2;
}
.hero .sub {
  color: #94a3b8;
  font-size: 0.9rem;
  margin-top: 5px;
  line-height: 1.45;
}

/* Metric KPI Cards */
.metric-grid {
  display: grid;
  gap: 12px;
  margin-bottom: 14px;
}
.metric-card {
  position: relative;
  background: linear-gradient(180deg, rgba(20, 29, 51, 0.85) 0%, rgba(11, 16, 30, 0.85) 100%);
  border: 1px solid rgba(148, 163, 184, 0.16);
  border-radius: 14px;
  padding: 14px 16px;
  text-align: left;
  backdrop-filter: blur(10px);
  box-shadow: 0 6px 20px rgba(0, 0, 0, 0.25), inset 0 1px 0 rgba(255, 255, 255, 0.05);
  transition: transform 0.18s ease, border-color 0.18s ease, box-shadow 0.18s ease;
}
.metric-card:hover {
  transform: translateY(-2px);
  border-color: rgba(0, 229, 255, 0.42);
  box-shadow: 0 10px 26px rgba(0, 0, 0, 0.35), 0 0 20px rgba(0, 229, 255, 0.08);
}
.metric-card .lbl {
  color: #8b9dc3;
  font-size: 0.69rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 1.2px;
  margin-bottom: 6px;
}
.metric-card .val {
  font-size: 1.65rem;
  font-weight: 800;
  letter-spacing: -0.02em;
  line-height: 1.15;
}
.metric-card .hint {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.68rem;
  color: #64748b;
  margin-top: 5px;
}
.v-cyan { color: #00e5ff; }
.v-red { color: #ff2d75; }
.v-amber { color: #ffb020; }
.v-green { color: #2dd4a0; }
.v-violet { color: #a78bfa; }
.v-white { color: #f1f5f9; }

/* Elevated Glass Card / Run Card */
.soc-card, .run-card {
  background: linear-gradient(180deg, rgba(17, 25, 45, 0.82) 0%, rgba(10, 15, 28, 0.82) 100%);
  border: 1px solid rgba(148, 163, 184, 0.15);
  border-radius: 16px;
  padding: 16px 20px;
  margin-bottom: 14px;
  box-shadow: 0 8px 28px rgba(0, 0, 0, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.05);
}
.soc-card-warn {
  background: linear-gradient(135deg, rgba(245, 158, 11, 0.10), rgba(15, 23, 42, 0.88));
  border: 1px solid rgba(245, 158, 11, 0.32);
  border-radius: 14px;
  padding: 12px 18px;
  margin-bottom: 14px;
  color: #fde68a;
  font-size: 0.86rem;
}
.run-card .run-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

/* Status Dots */
.dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; flex-shrink: 0; }
.dot-run { background: #ffb020; box-shadow: 0 0 12px #ffb020; animation: pulse 1.2s infinite; }
.dot-done { background: #2dd4a0; box-shadow: 0 0 10px rgba(45, 212, 160, 0.65); }
.dot-crit { background: #ff2d75; box-shadow: 0 0 10px rgba(255, 45, 117, 0.65); }
.mono { font-family: 'JetBrains Mono', monospace; }

/* Stage pipeline */
.stage-chain { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.stage-pill {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.68rem;
  font-weight: 600;
  padding: 4px 10px;
  border-radius: 999px;
  letter-spacing: 0.4px;
  border: 1px solid;
}
.p-done { color: #2dd4a0; border-color: rgba(45, 212, 160, 0.45); background: rgba(45, 212, 160, 0.08); }
.p-run  { color: #ffb020; border-color: rgba(255, 176, 32, 0.55); background: rgba(255, 176, 32, 0.09); animation: pulse 1.8s infinite; }
.p-warn { color: #ff2d75; border-color: rgba(255, 45, 117, 0.55); background: rgba(255, 45, 117, 0.08); }
@keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.52; } }

/* Agent Terminal */
.terminal {
  background: #04070f;
  border: 1px solid rgba(0, 229, 255, 0.22);
  border-radius: 14px;
  padding: 14px 18px;
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.78rem;
  color: #cbd5e1;
  max-height: 440px;
  overflow-y: auto;
  line-height: 1.65;
  box-shadow: inset 0 2px 16px rgba(0, 0, 0, 0.65);
}
.terminal .t { color: #64748b; }
.terminal .agent-det { color: #00e5ff; font-weight: 600; }
.terminal .agent-law { color: #ffb020; font-weight: 600; }
.terminal .agent-scr { color: #a78bfa; font-weight: 600; }
.terminal .agent-eng { color: #2dd4a0; font-weight: 600; }
.terminal .agent-app { color: #ff2d75; font-weight: 600; }

/* Chips / Badges */
.chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.67rem;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 6px;
  margin: 2px 4px 2px 0;
  letter-spacing: 0.4px;
  white-space: nowrap;
}
.chip-allow, .chip-low, .chip-green {
  background: rgba(45, 212, 160, 0.13);
  color: #34d399;
  border: 1px solid rgba(45, 212, 160, 0.38);
}
.chip-approval, .chip-high, .chip-amber {
  background: rgba(255, 176, 32, 0.13);
  color: #fbbf24;
  border: 1px solid rgba(255, 176, 32, 0.38);
}
.chip-deny, .chip-crit, .chip-red {
  background: rgba(255, 45, 117, 0.15);
  color: #fb7185;
  border: 1px solid rgba(255, 45, 117, 0.45);
}
.chip-info, .chip-medium, .chip-cyan {
  background: rgba(0, 229, 255, 0.11);
  color: #38bdf8;
  border: 1px solid rgba(0, 229, 255, 0.32);
}
.chip-violet {
  background: rgba(139, 92, 246, 0.14);
  color: #c4b5fd;
  border: 1px solid rgba(139, 92, 246, 0.38);
}
.chip-muted {
  background: rgba(100, 116, 139, 0.14);
  color: #94a3b8;
  border: 1px solid rgba(148, 163, 184, 0.25);
}

/* Section Headers */
.sec {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin: 20px 0 10px;
  padding-bottom: 6px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.10);
}
.sec-left { display: flex; align-items: center; gap: 10px; }
.sec .bar {
  width: 4px;
  height: 20px;
  border-radius: 2px;
  background: linear-gradient(180deg, #00e5ff, #8b5cf6);
  box-shadow: 0 0 10px rgba(0, 229, 255, 0.35);
}
.sec h3 {
  margin: 0;
  font-size: 1.03rem;
  font-weight: 700;
  color: #f1f5f9;
  letter-spacing: 0.2px;
}
.sec .sec-sub {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.72rem;
  color: #64748b;
}

/* Native Streamlit Widget Refinements */
div[data-testid="stDataFrame"] {
  border: 1px solid rgba(148, 163, 184, 0.16) !important;
  border-radius: 14px !important;
  overflow: hidden;
  box-shadow: 0 6px 22px rgba(0, 0, 0, 0.28);
}

div[data-testid="stExpander"] {
  background: rgba(15, 23, 42, 0.58) !important;
  border: 1px solid rgba(148, 163, 184, 0.15) !important;
  border-radius: 12px !important;
}

div[data-testid="stVerticalBlockBorderWrapper"] > div {
  border-color: rgba(148, 163, 184, 0.18) !important;
  border-radius: 14px !important;
  background: rgba(15, 23, 42, 0.52) !important;
}

.stTabs [data-baseweb="tab-list"] {
  gap: 6px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.14);
}
.stTabs [data-baseweb="tab"] {
  border-radius: 10px 10px 0 0;
  padding: 8px 18px;
  font-weight: 600;
  color: #94a3b8;
  background: rgba(15, 23, 42, 0.4);
}
.stTabs [aria-selected="true"] {
  color: #00e5ff !important;
  background: rgba(0, 229, 255, 0.08) !important;
}

.stButton > button, .stDownloadButton > button {
  border-radius: 10px !important;
  font-weight: 600 !important;
  transition: all 0.16s ease !important;
}
.stButton > button[kind="primary"] {
  background: linear-gradient(135deg, #0ea5e9 0%, #6366f1 100%) !important;
  border: 1px solid rgba(56, 189, 248, 0.45) !important;
  color: #ffffff !important;
  box-shadow: 0 4px 16px rgba(14, 165, 233, 0.25) !important;
}
.stButton > button[kind="primary"]:hover {
  box-shadow: 0 6px 22px rgba(0, 229, 255, 0.38) !important;
  transform: translateY(-1px);
}

/* Custom scrollbar */
::-webkit-scrollbar { width: 7px; height: 7px; }
::-webkit-scrollbar-track { background: rgba(15, 23, 42, 0.4); }
::-webkit-scrollbar-thumb { background: rgba(100, 116, 139, 0.45); border-radius: 4px; }
::-webkit-scrollbar-thumb:hover { background: rgba(0, 229, 255, 0.5); }

/* Responsive grid fallback */
@media (max-width: 900px) {
  .metric-grid { grid-template-columns: repeat(2, 1fr) !important; }
}
</style>
"""


def esc(value: object) -> str:
    """Escape arbitrary values for safe HTML interpolation."""
    return html.escape("" if value is None else str(value), quote=True)


def apply() -> None:
    """Inject the shared Dark-SOC stylesheet."""
    st.markdown(CSS, unsafe_allow_html=True)


def render_sidebar_brand(extra_caption: str = "") -> None:
    """Render a consistent SentinelBank SOC header and safety badge in the sidebar."""
    with st.sidebar:
        st.markdown(
            '<div class="sb-brand">'
            '<div class="sb-title">🛡️ SentinelBank SOC</div>'
            '<div class="sb-sub">OFFLINE · MULTI-AGENT · SIMULATION</div>'
            '</div>',
            unsafe_allow_html=True,
        )
        if extra_caption:
            st.caption(extra_caption)


def hero(title: str, subtitle: str, right_html: str = "") -> None:
    """Render the page hero banner with optional right-side status badges."""
    right_block = f'<div class="hero-right">{right_html}</div>' if right_html else ""
    st.markdown(
        f"""<div class="hero">
  <div class="hero-left">
    <h1>{esc(title)}</h1>
    <div class="sub">{esc(subtitle)}</div>
  </div>
  {right_block}
</div>""",
        unsafe_allow_html=True,
    )


def section_header(title: str, subtitle: str = "") -> None:
    """Render a styled section header with gradient accent bar."""
    sub_html = f'<span class="sec-sub">{esc(subtitle)}</span>' if subtitle else ""
    st.markdown(
        f'<div class="sec"><div class="sec-left"><div class="bar"></div>'
        f'<h3>{esc(title)}</h3></div>{sub_html}</div>',
        unsafe_allow_html=True,
    )


def chip(text: object, variant: str = "info") -> str:
    """Return an HTML badge chip with automatic HTML escaping."""
    return f'<span class="chip chip-{esc(variant)}">{esc(text)}</span>'


def severity_chip(severity: str) -> str:
    """Return a color-coded severity chip."""
    sev = (severity or "UNKNOWN").upper()
    mapping = {
        "CRITICAL": "crit",
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
    }
    return chip(sev, mapping.get(sev, "muted"))


def decision_chip(decision: str) -> str:
    """Return a color-coded compliance decision chip."""
    dec = (decision or "UNKNOWN").upper()
    mapping = {
        "ALLOW": "allow",
        "REQUIRE_APPROVAL": "approval",
        "DENY": "deny",
    }
    return chip(dec, mapping.get(dec, "info"))


def metrics_row(items: list[tuple]) -> None:
    """Render a responsive KPI card grid.

    Each item is (label, value, color_class) or (label, value, color_class, hint).
    """
    cards = []
    for item in items:
        label, value, color = item[0], item[1], item[2]
        hint = item[3] if len(item) > 3 else ""
        hint_html = f'<div class="hint">{esc(hint)}</div>' if hint else ""
        cards.append(
            f'<div class="metric-card">'
            f'<div class="lbl">{esc(label)}</div>'
            f'<div class="val {esc(color)}">{esc(value)}</div>'
            f'{hint_html}</div>'
        )
    st.markdown(
        f'<div class="metric-grid" style="grid-template-columns:repeat({len(items)}, minmax(0, 1fr));">'
        f'{"".join(cards)}</div>',
        unsafe_allow_html=True,
    )


def api_get(path: str, params: dict | None = None, timeout: float = 30.0):
    """Perform a safe GET against the FastAPI backend."""
    r = httpx.get(f"{API}{path}", params=params, timeout=timeout, trust_env=False)
    r.raise_for_status()
    return r.json()


def api_request(method: str, path: str, json_body: dict | None = None,
                params: dict | None = None, timeout: float = 60.0):
    """Perform an HTTP request against the FastAPI backend with UI error handling."""
    r = httpx.request(method, f"{API}{path}", json=json_body, params=params,
                      timeout=timeout, trust_env=False)
    if r.status_code >= 400:
        st.error(f"API error {r.status_code}: {r.text[:300]}")
        return None
    return r.json()


def require_backend() -> None:
    """Show a clean connection banner and stop if the FastAPI backend is down."""
    try:
        api_get("/health", timeout=5.0)
    except Exception:
        st.markdown(
            '<div class="soc-card-warn">'
            '<strong>Backend API unreachable</strong> — Start the FastAPI server with '
            '<code>python run.py api</code> (expected at <code>' + esc(API) + '</code>).'
            '</div>',
            unsafe_allow_html=True,
        )
        st.stop()
