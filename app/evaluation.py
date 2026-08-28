from __future__ import annotations

from dataclasses import dataclass
from math import log
from typing import Sequence

import numpy as np


@dataclass(frozen=True)
class EvalMetrics:
    eer: float
    eer_threshold: float
    min_dcf: float
    min_dcf_threshold: float
    act_dcf: float
    beta: float

    def to_dict(self) -> dict:
        return {
            "eer": self.eer,
            "eer_threshold": self.eer_threshold,
            "min_dcf": self.min_dcf,
            "min_dcf_threshold": self.min_dcf_threshold,
            "act_dcf": self.act_dcf,
            "beta": self.beta,
        }


def _rates(labels: np.ndarray, scores: np.ndarray, threshold: float) -> tuple[float, float]:
    bona = labels == 1
    spoof = labels == 0
    if not bona.any() or not spoof.any():
        raise ValueError("Both bona fide and spoof trials are required")
    miss = float(np.mean(scores[bona] < threshold))
    fa = float(np.mean(scores[spoof] >= threshold))
    return miss, fa


def compute_metrics(labels: Sequence[int] | np.ndarray, scores: Sequence[float] | np.ndarray, c_miss: float = 1.0, c_fa: float = 10.0, p_spoof: float = 0.05) -> EvalMetrics:
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    if labels.shape != scores.shape or labels.ndim != 1:
        raise ValueError("labels and scores must be one-dimensional arrays of equal length")
    if labels.size < 2:
        raise ValueError("At least two trials are required")
    if not set(np.unique(labels)).issubset({0, 1}):
        raise ValueError("labels must contain only 0 (spoof) and 1 (bona fide)")
    if not 0 < p_spoof < 1:
        raise ValueError("p_spoof must be between 0 and 1")
    thresholds = np.unique(np.r_[scores, scores.min() - 1e-9, scores.max() + 1e-9])
    misses, fas = [], []
    for t in thresholds:
        miss, fa = _rates(labels, scores, float(t))
        misses.append(miss); fas.append(fa)
    misses = np.asarray(misses); fas = np.asarray(fas)
    eer_idx = int(np.argmin(np.abs(misses - fas)))
    eer = float((misses[eer_idx] + fas[eer_idx]) / 2.0)
    beta = (c_miss / c_fa) * ((1.0 - p_spoof) / p_spoof)
    dcf = beta * misses + fas
    min_idx = int(np.argmin(dcf))
    bayes_threshold = -log(beta)
    miss_b, fa_b = _rates(labels, scores, bayes_threshold)
    act_dcf = beta * miss_b + fa_b
    return EvalMetrics(eer=eer, eer_threshold=float(thresholds[eer_idx]), min_dcf=float(dcf[min_idx]), min_dcf_threshold=float(thresholds[min_idx]), act_dcf=float(act_dcf), beta=float(beta))
