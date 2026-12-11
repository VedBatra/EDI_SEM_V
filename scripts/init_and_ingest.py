"""CLI: initialize DB, seed environment, ingest generated dataset.

Usage:
    python -m scripts.init_and_ingest
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.database.db import init_db, session_scope
from backend.database.seed import seed_assets_users, ingest_events
from backend.dataset.generator import generate_dataset
from backend.config import get_settings

settings = get_settings()


def main() -> int:
    print("Initializing database (fresh) ...")
    init_db(drop_all=True)
    with session_scope() as db:
        counts = seed_assets_users(db)
        print(f"Seeded: {counts}")
        print("Generating dataset ...")
        ds = generate_dataset(target_size=settings.dataset_size,
                               seed=settings.dataset_seed,
                               attack_share=settings.anomaly_contamination)
        n = ingest_events(db, ds.events)
        print(f"Ingested {n} events.")
    print("Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
