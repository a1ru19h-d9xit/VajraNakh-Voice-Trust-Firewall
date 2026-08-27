from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable

import numpy as np


@dataclass(frozen=True)
class DetectionMetrics:
    samples: int
    bona_fide: int
    spoof: int
    threshold: float
    false_accept_rate: float
    false_reject_rate: float
    balanced_accuracy: float
    eer: float
    eer_threshold: float

    def to_dict(self) -> dict:
        return asdict(self)


def _validate(labels: Iterable[int], scores: Iterable[float]) -> tuple[np.ndarray, np.ndarray]:
    y = np.asarray(list(labels), dtype=np.int8)
    s = np.asarray(list(scores), dtype=np.float64)
    if y.ndim != 1 or s.ndim != 1 or y.size != s.size or y.size == 0:
        raise ValueError("labels and scores must be non-empty one-dimensional arrays of equal length")
    if not np.all(np.isin(y, [0, 1])):
        raise ValueError("labels must use 0 for bona fide and 1 for spoof")
    if len(np.unique(y)) < 2:
        raise ValueError("evaluation requires both bona fide and spoof samples")
    if not np.all(np.isfinite(s)) or np.any((s < 0) | (s > 1)):
        raise ValueError("scores must be finite probabilities in [0, 1]")
    return y, s


def rates_at_threshold(labels: Iterable[int], scores: Iterable[float], threshold: float) -> tuple[float, float, float]:
    y, s = _validate(labels, scores)
    threshold = float(np.clip(threshold, 0.0, 1.0))
    predicted_spoof = s >= threshold
    bona = y == 0
    spoof = y == 1
    false_accept_rate = float(np.mean(predicted_spoof[bona]))
    false_reject_rate = float(np.mean(~predicted_spoof[spoof]))
    tnr = 1.0 - false_accept_rate
    tpr = 1.0 - false_reject_rate
    return false_accept_rate, false_reject_rate, float((tnr + tpr) / 2.0)


def equal_error_rate(labels: Iterable[int], scores: Iterable[float]) -> tuple[float, float]:
    y, s = _validate(labels, scores)
    thresholds = np.unique(np.concatenate(([0.0], s, [1.0])))
    best_threshold = 0.5
    best_gap = float("inf")
    best_eer = 1.0
    for threshold in thresholds:
        far, frr, _ = rates_at_threshold(y, s, float(threshold))
        gap = abs(far - frr)
        if gap < best_gap:
            best_gap = gap
            best_threshold = float(threshold)
            best_eer = float((far + frr) / 2.0)
    return best_eer, best_threshold


def evaluate_detection(labels: Iterable[int], scores: Iterable[float], threshold: float = 0.5) -> DetectionMetrics:
    y, s = _validate(labels, scores)
    far, frr, balanced = rates_at_threshold(y, s, threshold)
    eer, eer_threshold = equal_error_rate(y, s)
    return DetectionMetrics(
        samples=int(y.size),
        bona_fide=int(np.sum(y == 0)),
        spoof=int(np.sum(y == 1)),
        threshold=float(threshold),
        false_accept_rate=far,
        false_reject_rate=frr,
        balanced_accuracy=balanced,
        eer=eer,
        eer_threshold=eer_threshold,
    )
