from __future__ import annotations

import math
from dataclasses import dataclass, asdict
from typing import Dict, Any

import librosa
import numpy as np


EPS = 1e-8


@dataclass
class AudioFeatures:
    duration_s: float
    rms: float
    zcr: float
    spectral_centroid_hz: float
    spectral_centroid_std_hz: float
    spectral_flatness: float
    spectral_rolloff_hz: float
    spectral_bandwidth_hz: float
    pitch_hz: float
    pitch_cv: float
    voiced_fraction: float
    mfcc_delta_std: float
    dynamic_range_db: float
    clipping_ratio: float
    quality_score: float
    usable_speech: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _finite(x: float, default: float = 0.0) -> float:
    return float(x) if np.isfinite(x) else default


def _quality_score(y: np.ndarray, sr: int, rms: float, clipping_ratio: float, voiced_fraction: float) -> float:
    # Operational signal-quality proxy, not an SNR estimator.
    rms_db = 20.0 * math.log10(max(rms, EPS))
    loudness = np.clip((rms_db + 50.0) / 35.0, 0.0, 1.0)
    clipping_penalty = np.clip(clipping_ratio * 20.0, 0.0, 1.0)
    speech_presence = np.clip(voiced_fraction / 0.55, 0.0, 1.0)
    score = 0.45 * loudness + 0.45 * speech_presence + 0.10 * (1.0 - clipping_penalty)
    return float(np.clip(score, 0.0, 1.0))


def _fast_pitch_stats(y: np.ndarray, sr: int) -> tuple[float, float, float]:
    """Fast FFT-autocorrelation pitch proxy for streaming windows.

    Returns median pitch (Hz), pitch coefficient of variation, and an
    approximate voiced-frame fraction. This is an auxiliary feature only.
    """
    frame_length = 1024
    hop = 512
    if y.size < frame_length:
        return 0.0, 0.0, 0.0

    # Frame without copying the whole signal, then subsample frames to cap work.
    frames = np.lib.stride_tricks.sliding_window_view(y, frame_length)[::hop]
    if frames.shape[0] > 64:
        idx = np.linspace(0, frames.shape[0] - 1, 64).astype(int)
        frames = frames[idx]

    window = np.hanning(frame_length).astype(np.float32)
    fw = frames * window
    rms = np.sqrt(np.mean(fw * fw, axis=1) + EPS)

    nfft = 2048
    spec = np.fft.rfft(fw, n=nfft, axis=1)
    ac = np.fft.irfft(spec * np.conj(spec), n=nfft, axis=1)[:, :frame_length]
    ac0 = np.maximum(ac[:, 0], EPS)

    min_lag = max(1, int(sr / 800.0))
    max_lag = min(frame_length - 1, int(sr / 55.0))
    region = ac[:, min_lag:max_lag + 1]
    rel = np.argmax(region, axis=1)
    lags = rel + min_lag
    strength = region[np.arange(region.shape[0]), rel] / ac0

    # Conservative voiced proxy: sufficient energy plus periodicity.
    voiced = (rms > 0.003) & (strength > 0.28)
    voiced_fraction = float(np.mean(voiced)) if voiced.size else 0.0
    if not np.any(voiced):
        return 0.0, 0.0, voiced_fraction

    pitches = sr / lags[voiced].astype(np.float32)
    pitch_hz = _finite(np.median(pitches))
    pitch_cv = _finite(np.std(pitches) / (np.mean(pitches) + EPS)) if pitches.size >= 3 else 0.0
    return pitch_hz, pitch_cv, voiced_fraction


def extract_features(y: np.ndarray, sr: int) -> AudioFeatures:
    y = np.asarray(y, dtype=np.float32).flatten()
    if y.size == 0:
        raise ValueError("Empty audio")

    # Remove DC offset and normalize gently; keep clipping evidence first.
    clipping_ratio = float(np.mean(np.abs(y) >= 0.985))
    y = y - float(np.mean(y))
    peak = float(np.max(np.abs(y))) + EPS
    if peak > 1.0:
        y = y / peak

    duration_s = y.size / float(sr)
    rms_frames = librosa.feature.rms(y=y, frame_length=1024, hop_length=256)[0]
    rms = _finite(np.mean(rms_frames))
    zcr = _finite(np.mean(librosa.feature.zero_crossing_rate(y, frame_length=1024, hop_length=256)[0]))

    S = np.abs(librosa.stft(y, n_fft=1024, hop_length=256, win_length=1024)) + EPS
    centroid = librosa.feature.spectral_centroid(S=S, sr=sr)[0]
    flatness = librosa.feature.spectral_flatness(S=S)[0]
    rolloff = librosa.feature.spectral_rolloff(S=S, sr=sr, roll_percent=0.90)[0]
    bandwidth = librosa.feature.spectral_bandwidth(S=S, sr=sr)[0]

    # Fast streaming-safe pitch proxy; auxiliary evidence only.
    pitch_hz, pitch_cv, voiced_fraction = _fast_pitch_stats(y, sr)

    mfcc = librosa.feature.mfcc(y=y, sr=sr, n_mfcc=20, n_fft=1024, hop_length=256)
    delta = librosa.feature.delta(mfcc)
    mfcc_delta_std = _finite(np.mean(np.std(delta, axis=1)))

    nonzero = rms_frames[rms_frames > EPS]
    if nonzero.size:
        p95 = np.percentile(nonzero, 95)
        p10 = np.percentile(nonzero, 10)
        dynamic_range_db = float(20.0 * np.log10((p95 + EPS) / (p10 + EPS)))
    else:
        dynamic_range_db = 0.0

    quality_score = _quality_score(y, sr, rms, clipping_ratio, voiced_fraction)
    usable_speech = bool(duration_s >= 1.0 and rms > 0.0035 and voiced_fraction > 0.10)

    return AudioFeatures(
        duration_s=round(duration_s, 3),
        rms=rms,
        zcr=zcr,
        spectral_centroid_hz=_finite(np.mean(centroid)),
        spectral_centroid_std_hz=_finite(np.std(centroid)),
        spectral_flatness=_finite(np.mean(flatness)),
        spectral_rolloff_hz=_finite(np.mean(rolloff)),
        spectral_bandwidth_hz=_finite(np.mean(bandwidth)),
        pitch_hz=pitch_hz,
        pitch_cv=pitch_cv,
        voiced_fraction=voiced_fraction,
        mfcc_delta_std=mfcc_delta_std,
        dynamic_range_db=dynamic_range_db,
        clipping_ratio=clipping_ratio,
        quality_score=quality_score,
        usable_speech=usable_speech,
    )


def speaker_embedding(y: np.ndarray, sr: int) -> np.ndarray:
    """Lightweight MVP embedding. Replace with ECAPA/x-vector for production."""
    y = np.asarray(y, dtype=np.float32).flatten()
    if sr != 16000:
        y = librosa.resample(y, orig_sr=sr, target_sr=16000)
        sr = 16000
    y, _ = librosa.effects.trim(y, top_db=35)
    if y.size < int(sr * 0.8):
        raise ValueError("Not enough voiced audio for enrollment")

    mfcc = librosa.feature.mfcc(y=y, sr=sr, n_mfcc=30, n_fft=512, hop_length=160)
    d1 = librosa.feature.delta(mfcc)
    stats = np.concatenate([
        np.mean(mfcc, axis=1), np.std(mfcc, axis=1),
        np.mean(d1, axis=1), np.std(d1, axis=1),
    ]).astype(np.float32)
    norm = float(np.linalg.norm(stats)) + EPS
    return stats / norm


def cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    a = np.asarray(a, dtype=np.float32)
    b = np.asarray(b, dtype=np.float32)
    denom = (np.linalg.norm(a) * np.linalg.norm(b)) + EPS
    return float(np.clip(np.dot(a, b) / denom, -1.0, 1.0))
