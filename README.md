# Offline Autonomous Cyber Defense Agent

**A Privacy-Preserving Multi-Agent AI Framework for Cyber Incident Detection and Response in Banking Environments**

> All data in this project is SYNTHETIC. The banking organization
> ("SentinelBank"), its hosts, users, IPs, security events, incidents and
> policy summaries are generated or authored for this academic project.
> No real banking data is used, stored or processed.

---

## 1. Problem statement

Banking SOCs face high alert volumes, a shortage of skilled analysts, and
strict privacy constraints that make cloud AI services unsuitable. This
project builds an **offline-first** system that runs on a single Windows 11
laptop: it generates synthetic banking security telemetry, detects
anomalies with machine learning, investigates incidents with specialized
local AI agents, validates every response action against compliance
policy (RAG), requires human approval where policy demands it, and
executes only **simulated** response actions — all fully audited.

## 2. Objectives

1. Synthetic banking environment + custom 20k-event dataset (10 attack categories, correlated multi-stage chains, leakage-safe splits).
2. SQLite persistence for events, incidents, agent findings, decisions, approvals, audit.
3. Isolation Forest anomaly detection with honest evaluation against ground-truth labels.
4. Three specialized agents: **Detective** (investigation, MITRE mapping), **Lawyer** (RAG compliance, ALLOW/DENY/REQUIRE_APPROVAL), **Scribe** (reports, playbooks, PDF).
5. Human-approval gate and simulation-only response execution.
6. Attack graph visualization and blast-radius analysis.
7. FastAPI backend + Streamlit SOC dashboard, fully integrated, no hardcoded stats.

## 3. System architecture

```
dataset generator ──► SQLite (cyber_defense.db) ◄── FastAPI API ◄── Streamlit UI
                            │        ▲                  │
              events +      │        │ agent findings    ├─► Ollama (local LLM, optional)
              anomaly       ▼        │                   │
              scores    Isolation                        └─► ChromaDB policy KB
                        Forest                        (NIST/PCI/ISO/RBI summaries,
                            │                          MiniLM embeddings)
                            ▼
                     incident builder ──► Detective Agent ──► Lawyer Agent (RAG)
                                              │                  │
                                              ▼                  ▼
                                        Scribe Agent      approval gate
                                        (report/playbook)        │
                                              │                  ▼
                                              └────► simulated response + audit log
```

Key design decisions:
- **Deterministic agent cores.** Correlation, classification, severity,
  MITRE mapping and compliance decisions are rule-based over real DB
  evidence. The LLM (Ollama) only phrases narratives, and every output
  records `llm_used: false` when it is off. No fabricated agent results.
- **Scenario-aware splits.** Every event of a multi-stage scenario lands
  in one split, so correlated records never leak between train and test.
- **Anomaly detection ≠ attack classification.** Isolation Forest is
  unsupervised; ground-truth labels are used only for threshold tuning
  and evaluation.
- **Simulation-only response.** `backend/response/simulation.py` has no
  real action layer; every "execution" writes a simulated result plus an
  audit row. REQUIRE_APPROVAL actions cannot execute until a human
  approves; DENY never executes.
- **No torch dependency.** ChromaDB's default embedder provides
  all-MiniLM-L6-v2 via ONNX runtime, keeping the stack light on a laptop.

## 4. Technology stack

Python 3.13 · FastAPI · Uvicorn · Pydantic · SQLAlchemy (SQLite) ·
scikit-learn · PyOD · pandas · NumPy · Ollama (optional LLM) · ChromaDB +
MiniLM (ONNX) · Streamlit · NetworkX · Plotly · reportlab · pytest.

## 5. Project structure

```
backend/
  config.py            settings (env-overridable, no secrets)
  main.py              FastAPI app
  api/                 routes (main.py, ops.py) + schemas.py
  agents/              detective_agent.py, lawyer_agent.py, scribe_agent.py,
                       llm_client.py (Ollama), evidence.py
  detection/           preprocessing.py, isolation_forest.py, evaluation.py,
                       incident_builder.py
  dataset/             environment.py, scenarios.py, generator.py, exporter.py
  rag/                 document_loader.py, policy_retriever.py
  response/            simulation.py, playbook_generator.py
  visualization/       attack_graph.py
  database/            db.py, models.py (9 tables), seed.py
frontend/
  app.py               Overview dashboard
  pages/               1_Live_Monitoring … 8_Audit_Logs (9 pages)
datasets/              generated/ (CSV/JSON/stats) + README.md
policies/              source_documents/ (6 attributed docs) + metadata/registry.json
models/                isolation_forest_v1.joblib, chroma/, evaluation_metrics.json
reports/               incident report PDFs
tests/                 pytest suite incl. end-to-end test
scripts/               generate_dataset, init_and_ingest, train_detector, run_pipeline
run.py                 launcher
requirements.txt, .env.example, .gitignore
```

## 6. Installation

```powershell
cd C:\Users\Ved\OneDrive\Desktop\EDI_SEM_V\Offline-Cyber-Defense-Agent
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt     # or the staged installs used during setup
```

Note: `sentence-transformers`/torch is NOT required — ChromaDB's ONNX
MiniLM embedder is used. `pip install chromadb` covers embeddings.

## 7. Ollama setup (optional but recommended)

1. Install from https://ollama.com/download (Windows).
2. `ollama pull llama3.2:3b` (small; ~2 GB) or `ollama pull llama3:8b`.
3. `ollama serve` (runs on http://localhost:11434).
4. Set `OLLAMA_MODEL` in `.env` to the model name you pulled.

Without Ollama everything still works: dataset, ML, DB, API, dashboard,
RAG and all decisions run in rule-engine mode and are clearly labeled
`llm_used: false` / "rule-engine".

## 8. Running the system

```powershell
# one-time / full demo data
python run.py init        # fresh DB, seed env, generate+ingest 20,000 events
python run.py train       # train Isolation Forest, tune, score, save model
python run.py incidents   # build incidents, run all agents, approval demo

# services
python run.py api         # FastAPI on 127.0.0.1:8000 (Swagger: /docs)
python run.py ui          # Streamlit on http://localhost:8501
```

Or the short path: `python run.py demo` (init + train + incidents).

## 9. Database schema (cyber_defense.db)

| table | purpose |
|---|---|
| assets | 18 synthetic hosts (zone, criticality, dept) |
| users | 12 synthetic users (role, admin, service) |
| security_events | events w/ FKs to assets/users, anomaly scores, split |
| incidents | uid, category, severity, status, linked event ids, summary |
| agent_analysis | per-agent JSON output, model used, confidence |
| policy_decisions | decision, reason, policy refs, risk, evidence count |
| response_playbooks | phased steps, report markdown, PDF path |
| approval_requests | action, target, status, execution result |
| audit_logs | every action: actor, entity, details, outcome, timestamp |

## 10. API endpoints (22, Swagger at /docs)

`GET /health` · `GET /api/stats` · `GET /api/events` (+filters, detail) ·
`GET /api/incidents` (list/detail/agent-analyses/attack-graph) ·
`POST /api/agents/detective/investigate` ·
`POST /api/agents/lawyer/evaluate` ·
`POST /api/agents/scribe/generate` · `GET /api/llm/status` ·
`GET /api/approvals` · `POST /api/approvals/decide` ·
`GET /api/compliance/decisions|policy-documents|policy-search` ·
`GET /api/audit-logs` ·
`POST /api/ops/generate-dataset|train|build-incidents` ·
`GET /api/ops/model-metrics`.

## 11. Model evaluation (measured, test split)

| metric | value |
|---|---|
| accuracy | 0.9397 |
| precision | 0.9576 |
| recall | 0.8979 |
| F1 | 0.9268 |
| ROC-AUC | 0.9893 |
| false positive rate | 0.0294 |

(From `models/evaluation_metrics.json`, produced by
`scripts/train_detector.py`; regenerate with `python run.py train`.)

## 12. Agent workflows

- **Detective**: pulls the incident's events + a related-events window
  (same users/hosts/IPs) from SQLite, classifies the pattern
  (multi-stage intrusion detection included), assigns severity,
  maps MITRE ATT&CK, returns confidence + recommendations. LLM adds a
  narrative only.
- **Lawyer**: embeds the incident + proposed action, retrieves policy
  chunks from ChromaDB, matches the internal playbook matrix, returns
  ALLOW / DENY / REQUIRE_APPROVAL with references and risk. No strong
  retrieval evidence ⇒ REQUIRE_APPROVAL (never an invented rule).
- **Scribe**: compiles incident + detective findings + compliance
  decisions into a markdown report, a phased playbook (containment /
  investigation / recovery / prevention) and a PDF.

## 13. Testing

```powershell
.\venv\Scripts\python.exe -m pytest tests -q
# 25 passed
```

Covers: dataset schema, reproducibility, scenario-leakage, CRUD, FK
integrity, feature matrix, model train/score/persistence, evaluation
math, RAG retrieval, lawyer decisions, approval gate + simulation,
audit trail, API endpoints (incl. 404/422), and the full E2E workflow.

## 14. Sample workflow (demonstration script)

1. `python run.py demo`
2. `python run.py api` and `python run.py ui`
3. Dashboard: Overview (live counts) → Live Monitoring → Incidents
   (open a CRITICAL multi-stage intrusion) → AI Agent Analysis (run the
   Detective; evaluate BLOCK_IP through the Lawyer) → Attack Graph
   (blast radius) → Response Center (approve the pending isolation,
   watch SIMULATED status) → Compliance Center (search the policy KB) →
   Analytics (confusion matrix, real metrics) → Audit Logs.

## 15. Security practices

Parameterized ORM queries only · no secrets in code (env/.env) ·
simulation-only response layer · human approval gate for impactful
actions · full audit logging · input validation via Pydantic + FastAPI
status codes · API binds 127.0.0.1 · synthetic data clearly banner-marked
throughout.

## 16. Limitations

- Synthetic telemetry approximates, not replicates, real banking SOC data.
- Anomaly detection is unsupervised; category attribution comes from the
  rule engine, not the Isolation Forest.
- Compliance decisions are educational; the system provides no legally
  certified compliance (policy docs are public summaries, properly attributed).
- UNSW-NB15 benchmark not integrated (schema-incompatible by design).
- Single-node SQLite; not a multi-tenant production deployment.

## 17. Troubleshooting

| symptom | fix |
|---|---|
| `ollama not recognized` | install Ollama or ignore: rule-engine mode |
| Chroma first-use slow | downloads ~80 MB MiniLM ONNX model once |
| port 8000 busy | `uvicorn backend.main:app --port 8001`, set `CDA_API_URL` |
| low memory | reduce `DATASET_SIZE`; skip Ollama |
| stale dashboard data | pages cache 10-15 s; press R / rerun |

## 18. Future enhancements

- UNSW-NB15 as a separate benchmark pipeline.
- Streaming ingestion (Kafka-style replay) with sliding-window detection.
- More agents (Threat-Intel correlator, Remediation planner).
- Role-based access control on the approval API.
- Postgres migration path behind the same SQLAlchemy models.


## 19. Autonomous mode (self-running pipeline)

The system no longer requires the user to trigger agents. The
**Auto-Defense Engine** (`backend/engine/auto_engine.py`) runs as a
daemon thread inside the API process and executes, every cycle:

```
incoming requests (synthetic live traffic)
  -> ingestion                          [engine]
  -> Isolation Forest anomaly scoring    [engine]
  -> anomaly clustering -> incident      [engine]
  -> investigation + MITRE mapping       [detective]
  -> policy evaluation per action        [lawyer (RAG)]
  -> ALLOW -> simulated / REQUIRE_APPROVAL [approval gate]
  -> report + playbook + PDF             [scribe]
  -> audit log                           [engine]
```

Every stage, timestamp and output is stored in the `pipeline_runs` /
`pipeline_steps` tables and streamed to the **Autonomous Operations**
dashboard page: live stage-chain pills per run, expandable agent
outputs, and an agent activity terminal. Start/stop from the page
sidebar or:

```
POST /api/auto/start?interval_seconds=10&batch_size=60
POST /api/auto/stop
GET  /api/auto/status
GET  /api/auto/runs/{run_uid}
```

Humans are involved only where policy demands it: REQUIRE_APPROVAL
actions appear as pending decisions in the Response Center.
