"""FastAPI application entrypoint.

Run:  .\\venv\\Scripts\\python.exe -m uvicorn backend.main:app --port 8000
Swagger UI: http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api import main as api_main
from backend.api import ops as api_ops
from backend.api import auto as api_auto
from backend.database.db import init_db

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("backend.main")

app = FastAPI(
    title="Offline Cyber Defense Agent API",
    version="0.1.0",
    description=("Privacy-preserving multi-agent cyber defense for a SYNTHETIC "
                 "banking environment. All data is synthetic."),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
    allow_methods=["*"], allow_headers=["*"],
)

app.include_router(api_main.router, prefix="/api")
app.include_router(api_ops.router, prefix="/api")
app.include_router(api_auto.router, prefix="/api")


@app.on_event("startup")
def startup() -> None:
    init_db()  # idempotent (adds pipeline tables)
    log.info("cyber_defense.db ready")


@app.get("/health")
def health():
    return {"status": "ok", "app": "offline-cyber-defense-agent"}
