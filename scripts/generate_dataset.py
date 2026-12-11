"""CLI: generate the synthetic SentinelBank dataset and export CSV/JSON/stats.

Usage (from project root):
    python -m scripts.generate_dataset [--size 20000] [--seed 42]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.dataset.generator import generate_dataset
from backend.dataset.exporter import export_all


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--size", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--attack-share", type=float, default=0.30)
    args = ap.parse_args()

    print(f"Generating {args.size} synthetic events (seed={args.seed}) ...")
    ds = generate_dataset(target_size=args.size, seed=args.seed,
                          attack_share=args.attack_share)
    paths = export_all(ds)
    print(json.dumps(ds.stats, indent=2)[:2000])
    print("\nExported:")
    for k, v in paths.items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
