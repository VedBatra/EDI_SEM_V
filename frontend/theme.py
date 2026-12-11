"""SentinelBank SOC design system (dark, professional, animated).

Shared CSS + HTML component helpers for every dashboard page.
All colors flow through CSS custom properties; motion respects
prefers-reduced-motion.
"""
from __future__ import annotations

import streamlit as st

CSS = """
<style>
:root {
  --bg: #070b14; --panel: rgba(17,24,39,.55); --line: rgba(148,163,184,.16);
  --cyan: #22d3ee; --violet: #a78bfa; --red: #fb7185; --amber: #fbbf24;
  --green: #34d399; --ink: #e6edf7; --muted: #8b9bbd;
  --grad: linear-gradient(90deg, #22d3ee, #7c3aed 55%, #fb7185);
}
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;800&family=JetBrains+Mono:wght@400;600&display=swap');

html, body, .stApp { font-family: Inter, system-ui, sans-serif !important; }
.stApp {
  background:
    radial-gradient(900px 480px at 12% -8%, rgba(124,58,237,.16), transparent 60%),
    radial-gradient(1000px 520px at 88% -12%, rgba(34,211,238,.13), transparent 55%),
    radial-gradient(800px 600px at 50% 120%, rgba(251,113,133,.08), transparent 60%),
    var(--bg) !important;
  color: var(--ink);
}
/* faint grid overlay */
.stApp::after {
  content:""; position: fixed; inset: 0; pointer-events: none; opacity: .5;
  background-image:
    linear-gradient(rgba(148,163,184,.05) 1px, transparent 1px),
    linear-gradient(90deg, rgba(148,163,184,.05) 1px, transparent 1px);
  background-size: 44px 44px; z-index: 0;
}
section.main > div { position: relative; z-index: 1; }

/* ── hero ─────────────────────────────────────────────────────── */
.hero {
  position: relative; overflow: hidden;
  border-radius: 20px; padding: 26px 30px; margin-bottom: 4px;
  background: linear-gradient(135deg, rgba(34,211,238,.10), rgba(124,58,237,.14) 60%, rgba(251,113,133,.08));
  border: 1px solid rgba(34,211,238,.28);
  box-shadow: 0 0 60px rgba(34,211,238,.10), inset 0 0 80px rgba(0,0,0,.35);
}
.hero::before {
  content:""; position:absolute; inset:-2px;
  background: linear-gradient(120deg, transparent 30%, rgba(255,255,255,.06) 50%, transparent 70%);
  background-size: 220% 100%; animation: sheen 9s linear infinite;
}
@keyframes sheen { 0% {background-position: 220% 0;} 100% {background-position: -120% 0;} }
.hero h1 {
  margin:0; font-size:2.05rem; font-weight:800; letter-spacing:.4px;
  background: var(--grad); -webkit-background-clip:text; background-clip:text; color:transparent;
}
.hero .sub { color: var(--muted); margin-top:6px; font-size:.92rem; }
.hero .pills { margin-top:10px; }

/* ── KPI cards ───────────────────────────────────────────────── */
.kpis { display:grid; gap:14px; }
.kpi {
  position:relative; border-radius:16px; padding:16px 18px 14px;
  background: linear-gradient(180deg, rgba(255,255,255,.055), rgba(255,255,255,.015));
  border:1px solid var(--line); backdrop-filter: blur(8px);
  transition: transform .18s ease, box-shadow .18s ease, border-color .18s ease;
}
.kpi:hover { transform: translateY(-4px); box-shadow: 0 14px 34px rgba(0,0,0,.45); }
.kpi .icon { font-size:1.3rem; margin-bottom:4px; }
.kpi .val { font-size:1.75rem; font-weight:800; letter-spacing:.4px; line-height:1.1; }
.kpi .lbl { color:var(--muted); font-size:.68rem; text-transform:uppercase; letter-spacing:1.6px; margin-top:3px; }
.kpi::after {
  content:""; position:absolute; left:16px; right:16px; bottom:0; height:2px;
  border-radius:2px; background: var(--accent, var(--cyan)); opacity:.65;
}
.c-cyan{color:var(--cyan);--accent:var(--cyan)} .c-violet{color:var(--violet);--accent:var(--violet)}
.c-red{color:var(--red);--accent:var(--red)} .c-amber{color:var(--amber);--accent:var(--amber)}
.c-green{color:var(--green);--accent:var(--green)} .c-white{color:var(--ink);--accent:#94a3b8}

/* ── sections ────────────────────────────────────────────────── */
.sec { display:flex; align-items:center; gap:10px; margin:22px 0 12px; }
.sec .bar { width:5px; height:22px; border-radius:3px; background: var(--grad); box-shadow:0 0 12px rgba(34,211,238,.5); }
.sec h3 { margin:0; font-size:1.06rem; letter-spacing:.4px; color:var(--ink); font-weight:700; }
.sec .hint { color:var(--muted); font-size:.8rem; margin-left:auto; }

/* ── panels & chips ───────────────────────────────────────────── */
.panel {
  border-radius:16px; padding:16px 20px; margin-bottom:14px;
  background: linear-gradient(180deg, rgba(255,255,255,.05), rgba(255,255,255,.02));
  border:1px solid var(--line); box-shadow: 0 10px 30px rgba(0,0,0,.35);
}
.chip {
  display:inline-block; font-size:.66rem; font-weight:700; letter-spacing:.6px;
  padding:3px 10px; border-radius:7px; margin:2px 4px 2px 0; border:1px solid;
}
.ch-allow { color:var(--green); border-color:rgba(52,211,153,.45); background:rgba(52,211,153,.10); }
.ch-warn  { color:var(--amber); border-color:rgba(251,191,36,.45); background:rgba(251,191,36,.10); }
.ch-deny  { color:var(--red); border-color:rgba(251,113,133,.45); background:rgba(251,113,133,.10); }
.ch-info  { color:var(--cyan); border-color:rgba(34,211,238,.4); background:rgba(34,211,238,.09); }
.ch-crit  { color:#ff9db1; border-color:rgba(251,113,133,.55); background:rgba(251,113,133,.14); }
.ch-vio   { color:var(--violet); border-color:rgba(167,139,250,.45); background:rgba(167,139,250,.10); }

/* ── pipeline timeline ───────────────────────────────────────── */
.tl { position:relative; margin:10px 0 4px; padding-left:26px; }
.tl::before { content:""; position:absolute; left:8px; top:6px; bottom:6px; width:2px;
  background: linear-gradient(180deg, var(--cyan), var(--violet)); opacity:.5; border-radius:2px; }
.tl-item { position:relative; margin:10px 0; }
.tl-item::before {
  content:""; position:absolute; left:-24px; top:5px; width:11px; height:11px; border-radius:50%;
  background: var(--dot, var(--cyan)); box-shadow:0 0 10px var(--dot, var(--cyan));
}
.tl-item .t { color:var(--muted); font-size:.72rem; font-family:'JetBrains Mono',monospace; }
.tl-item .s { font-weight:700; font-size:.86rem; }

/* stage pills */
.stage-pill {
  font-family:'JetBrains Mono',monospace; font-size:.66rem; font-weight:600;
  padding:4px 11px; border-radius:999px; border:1px solid; margin:3px 4px 3px 0;
  display:inline-block; letter-spacing:.4px;
}
.p-done { color:var(--green); border-color:rgba(52,211,153,.5); background:rgba(52,211,153,.07); }
.p-run  { color:var(--amber); border-color:rgba(251,191,36,.55); background:rgba(251,191,36,.08); animation:pulse 1.6s infinite; }
@keyframes pulse { 0%,100%{opacity:1;} 50%{opacity:.5;} }

/* ── terminal ────────────────────────────────────────────────── */
.term {
  border-radius:14px; overflow:hidden; border:1px solid rgba(34,211,238,.22);
  background:#04060c; box-shadow: inset 0 0 60px rgba(0,0,0,.6), 0 10px 30px rgba(0,0,0,.5);
}
.term .bar { display:flex; gap:7px; align-items:center; padding:9px 14px;
  background:linear-gradient(90deg, rgba(34,211,238,.10), rgba(124,58,237,.10)); border-bottom:1px solid rgba(148,163,184,.14);}
.term .bar i { width:10px; height:10px; border-radius:50%; display:inline-block; }
.term .bar .title { margin-left:8px; color:var(--muted); font-family:'JetBrains Mono',monospace; font-size:.72rem; }
.term .body {
  padding:14px 18px; font-family:'JetBrains Mono',monospace; font-size:.78rem;
  color:#a5e9ff; max-height:430px; overflow-y:auto; line-height:1.65;
}
.term .body .t { color:#57688f; }
.term .body .caret { display:inline-block; width:8px; height:14px; background:var(--cyan);
  vertical-align:-2px; animation: pulse 1s infinite; }
.a-eng{color:var(--green)} .a-det{color:var(--cyan)} .a-law{color:var(--amber)} .a-scr{color:var(--violet)} .a-app{color:var(--red)}

/* ── run cards ────────────────────────────────────────────────── */
.run-card {
  border-radius:18px; padding:18px 22px; margin-bottom:16px;
  background: linear-gradient(180deg, rgba(255,255,255,.05), rgba(255,255,255,.018));
  border:1px solid var(--line); box-shadow: 0 12px 36px rgba(0,0,0,.4);
  transition: border-color .2s ease, transform .15s ease;
}
.run-card:hover { border-color: rgba(34,211,238,.4); }
.dot { width:10px; height:10px; border-radius:50%; display:inline-block; }
.dot-run { background:var(--amber); box-shadow:0 0 12px var(--amber); animation:pulse 1.2s infinite; }
.dot-done { background:var(--green); box-shadow:0 0 10px rgba(52,211,153,.6); }

/* ── native widget polish ────────────────────────────────────── */
h1, h2, h3, h4 { color: var(--ink) !important; }
div[data-testid="stDataFrame"] { border:1px solid var(--line); border-radius:14px; overflow:hidden;
  box-shadow: 0 8px 26px rgba(0,0,0,.35); }
div[data-testid="stMetric"] { background: var(--panel); border:1px solid var(--line); border-radius:14px; padding:12px 14px; }
.stButton > button {
  border-radius: 12px !important; border: 1px solid rgba(34,211,238,.35) !important;
  background: linear-gradient(135deg, rgba(34,211,238,.12), rgba(124,58,237,.12)) !important;
  color: var(--ink) !important; font-weight: 600 !important;
  box-shadow: 0 4px 18px rgba(0,0,0,.35);
  transition: transform .15s ease, box-shadow .15s ease;
}
.stButton > button:hover { transform: translateY(-2px); box-shadow: 0 8px 24px rgba(34,211,238,.25); }
.stButton > button[kind="primary"] {
  background: linear-gradient(135deg, #0891b2, #7c3aed) !important; color: #fff !important;
  border: none !important;
}
div[data-testid="stExpander"] {
  border:1px solid var(--line) !important; border-radius:14px !important;
  background: rgba(17,24,39,.45) !important;
}
.stTabs [data-baseweb="tab"] {
  border-radius: 12px 12px 0 0 !important; padding: 8px 18px !important; color: var(--muted) !important;
  background: transparent !important; font-weight: 600;
}
.stTabs [aria-selected="true"] { color: var(--cyan) !important;
  background: linear-gradient(180deg, rgba(34,211,238,.14), transparent) !important;
  border-bottom: 2px solid var(--cyan) !important; }
.stTabs [data-baseweb="tab-highlight"] { background: var(--grad) !important; }
::-webkit-scrollbar { width: 9px; height: 9px; }
::-webkit-scrollbar-thumb { background: rgba(34,211,238,.28); border-radius: 6px; }
::-webkit-scrollbar-track { background: rgba(148,163,184,.06); }
div[data-testid="stSidebar"] { background: rgba(7,11,20,.85) !important; border-right:1px solid var(--line); }
.brand-mini { font-family:'JetBrains Mono',monospace; font-size:.68rem; color:var(--muted); letter-spacing:2px; text-transform:uppercase; }

@media (prefers-reduced-motion: reduce) {
  * { animation: none !important; transition: none !important; }
}
</style>
"""


def apply():
    st.markdown(CSS, unsafe_allow_html=True)


def hero(title: str, subtitle: str, chips: list[tuple[str, str]] | None = None):
    pills = ""
    if chips:
        pills = '<div class="pills">' + "".join(
            f'<span class="chip {cls}">{txt}</span>' for txt, cls in chips) + "</div>"
    st.markdown(
        f'<div class="hero"><h1>{title}</h1>'
        f'<div class="sub">{subtitle}</div>{pills}</div>',
        unsafe_allow_html=True)


def kpi_row(items: list[tuple[str, str, str, str]],
            cols: int | None = None):
    """items: [(icon, label, value, color-class)] rendered as one grid row."""
    n = cols or len(items)
    cells = "".join(
        f'<div class="kpi {color}"><div class="icon">{icon}</div>'
        f'<div class="val">{value}</div><div class="lbl">{label}</div></div>'
        for icon, label, value, color in items)
    st.markdown(
        f'<div class="kpis" style="display:grid;'
        f'grid-template-columns:repeat({n},1fr);">{cells}</div>',
        unsafe_allow_html=True)


def section(title: str, hint: str = ""):
    h = f'<span class="hint">{hint}</span>' if hint else ""
    st.markdown(f'<div class="sec"><div class="bar"></div><h3>{title}</h3>{h}</div>',
                unsafe_allow_html=True)


def panel(html: str):
    st.markdown(f'<div class="panel">{html}</div>', unsafe_allow_html=True)


def chips_row(pairs: list[tuple[str, str]]):
    st.markdown("".join(f'<span class="chip {cls}">{txt}</span>'
                        for txt, cls in pairs), unsafe_allow_html=True)


def timeline(steps: list[tuple[str, str, str, str]]):
    """steps: (time, agent_label, stage_text, color-class)."""
    items = "".join(
        f'<div class="tl-item" style="--dot: var(--{"cyan" if c=="c-cyan" else "violet" if c=="c-violet" else "green" if c=="c-green" else "amber" if c=="c-amber" else "red"})">'
        f'<span class="t">{t}</span> · <span class="s">{agent}</span> — {stage}</div>'
        for t, agent, stage, c in steps)
    st.markdown(f'<div class="tl">{items}</div>', unsafe_allow_html=True)


def terminal(lines: list[str], title: str = "agent-activity.log — live"):
    body = "<br/>".join(lines)
    st.markdown(
        f'''<div class="term"><div class="bar">
  <i style="background:#fb7185"></i><i style="background:#fbbf24"></i><i style="background:#34d399"></i>
  <span class="title">{title}</span></div>
  <div class="body">{body}<span class="caret"></span></div></div>''',
        unsafe_allow_html=True)


def stage_pills(done: set[tuple[str, str]], order: list[tuple[str, str]]) -> str:
    html = ""
    for agent, stage in order:
        if (agent, stage) in done:
            html += f'<span class="stage-pill p-done">✓ {stage}</span>'
        else:
            html += f'<span class="stage-pill p-run">◌ {stage}</span>'
    return html


def plotly_dark(fig) -> None:
    """Apply SOC chart styling in-place."""
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#8b9bbd", family="Inter"),
        margin=dict(t=14, b=10, l=10, r=10),
        xaxis=dict(gridcolor="rgba(148,163,184,.10)", zeroline=False),
        yaxis=dict(gridcolor="rgba(148,163,184,.10)", zeroline=False),
        legend=dict(bgcolor="rgba(0,0,0,0)"),
    )
    return fig
