#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import csv

from app.detector import analyze, decode_audio_bytes


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate labeled real/spoof WAV/FLAC/OGG folders locally.")
    parser.add_argument("real", type=Path)
    parser.add_argument("spoof", type=Path)
    parser.add_argument("--output", type=Path, default=Path("evaluation.csv"))
    args = parser.parse_args()
    rows = []
    for label, folder in (("real", args.real), ("spoof", args.spoof)):
        for path in sorted(p for p in folder.rglob("*") if p.suffix.lower() in {".wav", ".flac", ".ogg"}):
            samples, sr = decode_audio_bytes(path.read_bytes())
            result = analyze(samples, sr, source="evaluation")
            rows.append({"path": str(path), "label": label, "clone_score": result["clone_score"], "verdict": result["verdict"]})
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["path", "label", "clone_score", "verdict"])
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
