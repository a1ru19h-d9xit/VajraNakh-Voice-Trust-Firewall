from __future__ import annotations

import hashlib
import io
import math
import os
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

import numpy as np
import soundfile as sf

from .config import settings

MODEL_NAME = "AASIST / ASVspoof2019-LA"
MODEL_FILE = settings.model_dir / "aasist.onnx"
TARGET_SR = 16000


class DetectorError(RuntimeError):
    pass


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def model_status() -> dict[str, Any]:
    exists = MODEL_FILE.exists()
    checksum_ok = exists and _sha256(MODEL_FILE) == settings.model_sha256
    return {
        "ready": bool(exists and checksum_ok),
        "installed": exists,
        "checksum_ok": checksum_ok,
        "name": MODEL_NAME,
        "sample_rate": TARGET_SR,
        "window_samples": settings.model_window_samples,
        "license": "MIT",
        "source": "SpeechAntiSpoofingBenchmarks/AASIST",
        "confidence_calibrated": False,
    }


def download_model(force: bool = False) -> Path:
    settings.model_dir.mkdir(parents=True, exist_ok=True)
    if MODEL_FILE.exists() and not force and _sha256(MODEL_FILE) == settings.model_sha256:
        return MODEL_FILE
    MODEL_FILE.unlink(missing_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="aasist-", suffix=".onnx", dir=settings.model_dir)
    os.close(fd)
    temp = Path(temp_name)
    try:
        request = urllib.request.Request(
            settings.model_url,
            headers={"User-Agent": "VAJRANAKH/3 local-model-installer"},
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response, temp.open("wb") as output:  # nosec B310
                while block := response.read(1024 * 1024):
                    output.write(block)
        except Exception as exc:
            raise DetectorError(f"Could not download pretrained detector: {exc}") from exc
        actual = _sha256(temp)
        if actual != settings.model_sha256:
            raise DetectorError(f"Model checksum mismatch: expected {settings.model_sha256}, got {actual}")
        temp.replace(MODEL_FILE)
        return MODEL_FILE
    finally:
        temp.unlink(missing_ok=True)


def _mono(samples: np.ndarray) -> np.ndarray:
    array = np.asarray(samples, dtype=np.float32)
    if array.ndim == 1:
        return array
    if array.ndim == 2:
        return np.mean(array, axis=1, dtype=np.float32)
    raise DetectorError("Unsupported audio shape")


def _resample(samples: np.ndarray, source_rate: int) -> np.ndarray:
    if source_rate <= 0:
        raise DetectorError("Invalid sample rate")
    if source_rate == TARGET_SR:
        return samples.astype(np.float32, copy=False)
    if not len(samples):
        raise DetectorError("Audio is empty")
    target_len = max(1, int(round(len(samples) * TARGET_SR / source_rate)))
    old = np.linspace(0.0, 1.0, num=len(samples), endpoint=False)
    new = np.linspace(0.0, 1.0, num=target_len, endpoint=False)
    return np.interp(new, old, samples).astype(np.float32)


def _fit_window(samples: np.ndarray) -> np.ndarray:
    n = settings.model_window_samples
    if not len(samples):
        raise DetectorError("Audio is empty")
    if len(samples) >= n:
        return samples[:n]
    repeats = int(math.ceil(n / len(samples)))
    return np.tile(samples, repeats)[:n]


def decode_audio_bytes(data: bytes) -> tuple[np.ndarray, int]:
    try:
        samples, sample_rate = sf.read(io.BytesIO(data), dtype="float32", always_2d=False)
    except Exception as exc:
        raise DetectorError("Unsupported or unreadable audio. Use WAV, FLAC, or OGG.") from exc
    return _mono(np.asarray(samples)), int(sample_rate)


def quality_metrics(samples: np.ndarray, sample_rate: int) -> dict[str, Any]:
    samples = _mono(samples)
    if samples.size == 0:
        raise DetectorError("Audio is empty")
    abs_samples = np.abs(samples)
    rms = float(np.sqrt(np.mean(np.square(samples), dtype=np.float64)))
    peak = float(np.max(abs_samples))
    silence = float(np.mean(abs_samples < 0.005))
    clipping = float(np.mean(abs_samples >= 0.995))
    duration = len(samples) / max(sample_rate, 1)
    warnings: list[str] = []
    if duration < 2.0:
        warnings.append("Very short speech is less reliable; use at least 4 seconds when possible.")
    if rms < 0.01:
        warnings.append("Audio level is very low.")
    if clipping > 0.01:
        warnings.append("Audio is clipping; lower the input level.")
    if silence > 0.70:
        warnings.append("Most of the sample is silence.")
    return {
        "duration_seconds": round(duration, 3),
        "sample_rate": int(sample_rate),
        "rms": round(rms, 6),
        "peak": round(peak, 6),
        "silence_fraction": round(silence, 6),
        "clipping_fraction": round(clipping, 6),
        "warnings": warnings,
    }


def _verdict(clone_score: float) -> str:
    if clone_score >= settings.clone_threshold:
        return "LIKELY_CLONED"
    if clone_score <= settings.real_threshold:
        return "LIKELY_REAL"
    return "UNCERTAIN"


class AASISTDetector:
    def __init__(self, model_path: Path = MODEL_FILE):
        self.model_path = model_path
        self._session = None
        self._input_name: str | None = None
        self._output_name: str | None = None

    def _load(self) -> None:
        if self._session is not None:
            return
        status = model_status()
        if not status["ready"]:
            raise DetectorError("Pretrained AASIST detector is not ready. Run `python scripts/download_model.py`.")
        try:
            import onnxruntime as ort
        except ImportError as exc:
            raise DetectorError("onnxruntime is not installed") from exc
        self._session = ort.InferenceSession(str(self.model_path), providers=["CPUExecutionProvider"])
        self._input_name = self._session.get_inputs()[0].name
        self._output_name = self._session.get_outputs()[0].name

    def infer_window(self, window: np.ndarray) -> dict[str, float]:
        self._load()
        batch = _fit_window(window)[None, :].astype(np.float32)
        output = self._session.run([self._output_name], {self._input_name: batch})[0]  # type: ignore[union-attr]
        logits = np.asarray(output, dtype=np.float64).reshape(-1)
        if logits.size < 2:
            raise DetectorError(f"Unexpected model output shape: {np.asarray(output).shape}")
        shifted = logits[:2] - np.max(logits[:2])
        probs = np.exp(shifted) / np.sum(np.exp(shifted))
        bonafide = float(probs[1])
        return {
            "clone_score": 1.0 - bonafide,
            "bonafide_confidence_like": bonafide,
            "model_score": float(logits[1]),
        }

    def infer(self, samples: np.ndarray, sample_rate: int, max_segments: int = 30) -> dict[str, Any]:
        resampled = _resample(_mono(samples), sample_rate)
        n = settings.model_window_samples
        if len(resampled) <= n:
            raw_segments = [(0, resampled)]
        else:
            hop = max(TARGET_SR * 3, n // 2)
            starts = list(range(0, max(1, len(resampled) - n + 1), hop))
            last_start = max(0, len(resampled) - n)
            if not starts or starts[-1] != last_start:
                starts.append(last_start)
            if len(starts) > max_segments:
                indices = np.linspace(0, len(starts) - 1, max_segments, dtype=int)
                starts = [starts[i] for i in indices]
            raw_segments = [(start, resampled[start : start + n]) for start in starts]

        segments: list[dict[str, Any]] = []
        for start, window in raw_segments:
            result = self.infer_window(window)
            score = float(result["clone_score"])
            segments.append(
                {
                    "start_seconds": round(start / TARGET_SR, 3),
                    "end_seconds": round((start + min(len(window), n)) / TARGET_SR, 3),
                    "clone_score": round(score, 6),
                    "verdict": _verdict(score),
                }
            )
        scores = np.array([segment["clone_score"] for segment in segments], dtype=np.float64)
        aggregate = float(np.mean(scores))
        strongest = float(np.max(scores))
        first = self.infer_window(raw_segments[0][1])
        return {
            "verdict": _verdict(aggregate),
            "clone_score": round(aggregate, 6),
            "max_segment_clone_score": round(strongest, 6),
            "model_score": round(float(first["model_score"]), 6),
            "bonafide_confidence_like": round(1.0 - aggregate, 6),
            "segments": segments,
            "model": MODEL_NAME,
            "calibrated_probability": False,
        }


_detector = AASISTDetector()


def analyze(samples: np.ndarray, sample_rate: int, source: str = "upload") -> dict[str, Any]:
    metrics = quality_metrics(samples, sample_rate)
    inference = _detector.infer(samples, sample_rate)
    warnings = list(metrics.pop("warnings"))
    if inference["verdict"] == "UNCERTAIN":
        warnings.append("The detector is uncertain. Do not use this result alone for a financial or identity decision.")
    return {
        "source": source,
        "duration_seconds": metrics["duration_seconds"],
        "sample_rate": metrics["sample_rate"],
        "quality": metrics,
        "warnings": warnings,
        **inference,
    }
