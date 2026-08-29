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


def model_status() -> dict[str, Any]:
    return {
        "ready": MODEL_FILE.exists(),
        "name": MODEL_NAME,
        "path": str(MODEL_FILE),
        "sample_rate": TARGET_SR,
        "window_samples": settings.model_window_samples,
        "license": "MIT",
        "source": "SpeechAntiSpoofingBenchmarks/AASIST",
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def download_model(force: bool = False) -> Path:
    settings.model_dir.mkdir(parents=True, exist_ok=True)
    if MODEL_FILE.exists() and not force:
        if _sha256(MODEL_FILE) == settings.model_sha256:
            return MODEL_FILE
        MODEL_FILE.unlink(missing_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="aasist-", suffix=".onnx", dir=settings.model_dir)
    os.close(fd)
    temp = Path(temp_name)
    try:
        request = urllib.request.Request(settings.model_url, headers={"User-Agent": "VAJRANAKH/2 local-model-installer"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response, temp.open("wb") as out:  # nosec B310 - configured HTTPS model source
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    out.write(block)
        except Exception as exc:
            raise DetectorError(f"Could not download pretrained model: {exc}") from exc
        digest = _sha256(temp)
        if digest != settings.model_sha256:
            raise DetectorError(f"Model checksum mismatch: expected {settings.model_sha256}, got {digest}")
        temp.replace(MODEL_FILE)
        return MODEL_FILE
    finally:
        temp.unlink(missing_ok=True)


def _mono(samples: np.ndarray) -> np.ndarray:
    if samples.ndim == 1:
        return samples.astype(np.float32, copy=False)
    return np.mean(samples, axis=1, dtype=np.float32)


def _resample(samples: np.ndarray, source_rate: int) -> np.ndarray:
    if source_rate == TARGET_SR:
        return samples.astype(np.float32, copy=False)
    if source_rate <= 0:
        raise DetectorError("Invalid sample rate")
    target_len = max(1, int(round(len(samples) * TARGET_SR / source_rate)))
    old = np.linspace(0.0, 1.0, num=len(samples), endpoint=False)
    new = np.linspace(0.0, 1.0, num=target_len, endpoint=False)
    return np.interp(new, old, samples).astype(np.float32)


def _window(samples: np.ndarray) -> np.ndarray:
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
        raise DetectorError("Unsupported or unreadable audio. Use WAV, FLAC, or OGG for the local detector.") from exc
    return _mono(np.asarray(samples)), int(sample_rate)


def quality_metrics(samples: np.ndarray, sample_rate: int) -> dict[str, Any]:
    if samples.size == 0:
        raise DetectorError("Audio is empty")
    abs_samples = np.abs(samples)
    rms = float(np.sqrt(np.mean(np.square(samples), dtype=np.float64)))
    peak = float(np.max(abs_samples))
    silence = float(np.mean(abs_samples < 0.005))
    clipping = float(np.mean(abs_samples >= 0.995))
    warnings: list[str] = []
    duration = len(samples) / max(sample_rate, 1)
    if duration < 2.0:
        warnings.append("Very short samples are less reliable; use 4–10 seconds of clear speech.")
    if rms < 0.01:
        warnings.append("Audio level is very low.")
    if clipping > 0.01:
        warnings.append("Audio is clipping; re-record at a lower input level.")
    if silence > 0.70:
        warnings.append("Most of the sample is silence.")
    return {
        "duration_seconds": round(duration, 3),
        "sample_rate": sample_rate,
        "rms": round(rms, 6),
        "peak": round(peak, 6),
        "silence_fraction": round(silence, 6),
        "clipping_fraction": round(clipping, 6),
        "warnings": warnings,
    }


class AASISTDetector:
    def __init__(self, model_path: Path = MODEL_FILE):
        self.model_path = model_path
        self._session = None
        self._input_name: str | None = None
        self._output_name: str | None = None

    def _load(self) -> None:
        if self._session is not None:
            return
        if not self.model_path.exists():
            raise DetectorError("Pretrained AASIST model is not installed. Run `python scripts/download_model.py`.")
        try:
            import onnxruntime as ort
        except ImportError as exc:
            raise DetectorError("onnxruntime is not installed") from exc
        self._session = ort.InferenceSession(str(self.model_path), providers=["CPUExecutionProvider"])
        self._input_name = self._session.get_inputs()[0].name
        self._output_name = self._session.get_outputs()[0].name

    def infer(self, samples: np.ndarray, sample_rate: int) -> dict[str, Any]:
        self._load()
        mono = _resample(_mono(np.asarray(samples)), sample_rate)
        window = _window(mono)[None, :].astype(np.float32)
        output = self._session.run([self._output_name], {self._input_name: window})[0]  # type: ignore[union-attr]
        logits = np.asarray(output, dtype=np.float64).reshape(-1)
        if logits.size < 2:
            raise DetectorError(f"Unexpected model output shape: {np.asarray(output).shape}")
        shifted = logits[:2] - np.max(logits[:2])
        probs = np.exp(shifted) / np.sum(np.exp(shifted))
        bonafide_confidence = float(probs[1])
        clone_score = 1.0 - bonafide_confidence
        if clone_score >= settings.clone_threshold:
            verdict = "LIKELY_CLONED"
        elif clone_score <= settings.real_threshold:
            verdict = "LIKELY_REAL"
        else:
            verdict = "UNCERTAIN"
        return {
            "verdict": verdict,
            "clone_score": round(clone_score, 6),
            "model_score": round(float(logits[1]), 6),
            "bonafide_confidence_like": round(bonafide_confidence, 6),
            "model": MODEL_NAME,
            "calibrated_probability": False,
        }


_detector = AASISTDetector()


def analyze(samples: np.ndarray, sample_rate: int, source: str = "upload") -> dict[str, Any]:
    metrics = quality_metrics(samples, sample_rate)
    result = _detector.infer(samples, sample_rate)
    return {"source": source, **metrics, **result}
