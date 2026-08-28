from __future__ import annotations

import argparse, csv, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))
from app.evaluation import compute_metrics

def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate VAJRANAKH detector scores using ASVspoof-style metrics.")
    parser.add_argument("csv_path", type=Path, help="CSV with columns label,score; higher score = bona fide")
    args = parser.parse_args()
    labels, scores = [], []
    with args.csv_path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            raw = row["label"].strip().lower()
            labels.append(1 if raw in {"1","bonafide","bona_fide","real","human"} else 0)
            scores.append(float(row["score"]))
    print(json.dumps(compute_metrics(labels, scores).to_dict(), indent=2))
if __name__ == "__main__": main()
