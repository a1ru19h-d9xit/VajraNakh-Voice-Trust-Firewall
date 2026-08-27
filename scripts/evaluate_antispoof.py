#!/usr/bin/env python3
"""Evaluate a configured VAJRANAKH anti-spoof model on a real labeled dataset.

Manifest format (CSV, no header required):
/path/to/audio.wav,bonafide
/path/to/spoof.wav,spoof

This tool intentionally refuses to evaluate when no learned checkpoint is configured.
It does not use the heuristic forensic fallback as a substitute for model validation.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import librosa
import numpy as np
import soundfile as sf

from app.evaluation import evaluate_detection
from app.model_adapter import AntiSpoofModel


def load_audio(path: Path) -> np.ndarray:
    try:
        y, sr = sf.read(path, dtype="float32", always_2d=False)
        if np.ndim(y) > 1:
            y = np.mean(y, axis=1)
    except Exception:
        y, sr = librosa.load(path, sr=None, mono=True)
    y = np.asarray(y, dtype=np.float32).reshape(-1)
    if sr != 16000:
        y = librosa.resample(y, orig_sr=sr, target_sr=16000)
    return y


def read_manifest(path: Path):
    with path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.reader(handle):
            if not row or row[0].strip().startswith("#"):
                continue
            if len(row) < 2:
                raise ValueError(f"Invalid manifest row: {row}")
            audio = Path(row[0].strip()).expanduser()
            label = row[1].strip().lower()
            if label not in {"bonafide", "bona_fide", "real", "spoof", "fake"}:
                raise ValueError(f"Unknown label {row[1]!r}")
            yield audio, 0 if label in {"bonafide", "bona_fide", "real"} else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--max-samples", type=int, default=0)
    args = parser.parse_args()

    model = AntiSpoofModel()
    if not model.available:
        raise SystemExit("No learned anti-spoof checkpoint is configured. Set VAJRANAKH_ANTISPOOF_TORCHSCRIPT first.")

    labels: list[int] = []
    scores: list[float] = []
    errors: list[dict] = []
    for index, (audio_path, label) in enumerate(read_manifest(args.manifest)):
        if args.max_samples and index >= args.max_samples:
            break
        try:
            audio = load_audio(audio_path)
            result = model.predict(audio)
            if result.score is None:
                raise RuntimeError("model did not return a score")
            labels.append(label)
            scores.append(float(result.score))
        except Exception as exc:
            errors.append({"path": str(audio_path), "error": str(exc)[:300]})

    metrics = evaluate_detection(labels, scores, threshold=args.threshold)
    report = metrics.to_dict()
    report["model_mode"] = model.predict(np.zeros(16000, dtype=np.float32)).mode
    report["failed_files"] = len(errors)
    report["errors"] = errors[:20]
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
