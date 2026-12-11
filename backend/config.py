"""
Central configuration for the Offline Autonomous Cyber Defense Agent.

All values can be overridden via environment variables (see .env.example).
No secrets are hardcoded; defaults are safe for a student laptop demo.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Project paths ---------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "datasets"
GENERATED_DIR = DATA_DIR / "generated"
PROCESSED_DIR = DATA_DIR / "processed"
POLICY_DIR = BASE_DIR / "policies"
MODEL_DIR = BASE_DIR / "models"
REPORT_DIR = BASE_DIR / "reports"
CHROMA_DIR = BASE_DIR / "models" / "chroma"

for _d in (GENERATED_DIR, PROCESSED_DIR, POLICY_DIR / "source_documents",
           POLICY_DIR / "metadata", MODEL_DIR, REPORT_DIR, CHROMA_DIR):
    _d.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── App ─────────────────────────────────────────────────────────────
    app_name: str = "Offline Cyber Defense Agent"
    app_version: str = "0.1.0"
    environment: str = "development"  # development | demonstration
    synthetic_data_banner: str = "SYNTHETIC DATA - fictional bank, not real records"

    # ── Database ────────────────────────────────────────────────────────
    database_url: str = f"sqlite:///{BASE_DIR / 'cyber_defense.db'}"

    # ── Dataset generation ─────────────────────────────────────────────
    dataset_seed: int = 42
    dataset_size: int = 20000
    train_ratio: float = 0.70
    val_ratio: float = 0.15   # remainder -> test
    anomaly_contamination: float = 0.30  # approx share of attack records

    # ── ML detection ───────────────────────────────────────────────────
    iforest_n_estimators: int = 200
    iforest_contamination: float = 0.02  # expected anomaly share at inference
    iforest_random_state: int = 42
    anomaly_score_threshold: float = 0.6  # score >= threshold => anomalous
    model_path: str = str(MODEL_DIR / "isolation_forest_v1.joblib")

    # ── Ollama / local LLM ─────────────────────────────────────────────
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"  # small default; override with LLAMA 8B
    ollama_timeout_seconds: float = 90.0
    llm_required: bool = False  # if True, agent endpoints fail when Ollama down

    # ── RAG / ChromaDB ─────────────────────────────────────────────────
    chroma_persist_dir: str = str(CHROMA_DIR)
    chroma_collection_name: str = "policy_kb"
    embedding_model_name: str = "all-MiniLM-L6-v2"  # via chroma default ONNX
    rag_top_k: int = 5

    # ── Response simulation ────────────────────────────────────────────
    response_mode: str = "simulation"  # ALWAYS simulation; no real actions
    require_approval_above_severity: str = "MEDIUM"  # HUMAN gate

    # ── API ─────────────────────────────────────────────────────────────
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    # ── Frontend ───────────────────────────────────────────────────────
    dashboard_title: str = "SentinelBank SOC - Offline Cyber Defense Agent"


@lru_cache
def get_settings() -> Settings:
    return Settings()
