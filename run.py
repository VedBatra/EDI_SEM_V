#!/usr/bin/env python3
"""Convenience launcher for the Offline Cyber Defense Agent.

Usage:
    python run.py            # show help
    python run.py init       # init DB + seed + generate & ingest dataset
    python run.py train      # train detector, score events, save model
    python run.py incidents  # build incidents + run all agents
    python run.py api        # start FastAPI (Swagger at /docs)
    python run.py ui         # start Streamlit dashboard
    python run.py demo       # init -> train -> incidents (full demo data)
"""
from __future__ import annotations

import subprocess
import sys

PY = sys.executable
MODES = {
    "init": ["-m", "scripts.init_and_ingest"],
    "train": ["-m", "scripts.train_detector"],
    "incidents": ["-m", "scripts.run_pipeline", "--max-incidents", "5"],
    "api": ["-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8000"],
    "ui": ["-m", "streamlit", "run", "frontend/app.py"],
}


def sh(args: list[str]) -> int:
    print("+", " ".join([PY] + args))
    return subprocess.call([PY] + args)


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "help"
    if mode in ("help", "--help", "-h"):
        print(__doc__)
        return 0
    if mode == "demo":
        for step in ("init", "train", "incidents"):
            rc = sh(MODES[step])
            if rc != 0:
                return rc
        print("Demo data ready. Start: python run.py api  and  python run.py ui")
        return 0
    if mode in MODES:
        return sh(MODES[mode])
    print(f"unknown mode: {mode}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
