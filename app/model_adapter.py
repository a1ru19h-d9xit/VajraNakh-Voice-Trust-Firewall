from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np

try:
    import torch
except Exception:  # pragma: no cover
    torch = None


@dataclass
class ModelResult:
    score: Optional[float]
    mode: str
    detail: str


class AntiSpoofModel:
    """
    Production-safe adapter boundary.

    Set VAJRANAKH_ANTISPOOF_TORCHSCRIPT to a TorchScript checkpoint to enable
    learned anti-spoof scoring. NIVRA_ANTISPOOF_TORCHSCRIPT and
    VOXTRUST_ANTISPOOF_TORCHSCRIPT remain supported as compatibility fallbacks.

    Expected TorchScript input: float tensor [B, T] at 16 kHz.
    Expected output: either [B], [B,1], or [B,2]. For 2 logits, index 1 is treated
    as spoof probability after softmax. Validate this convention for your checkpoint.
    """

    def __init__(self) -> None:
        self.path = (
            os.getenv("VAJRANAKH_ANTISPOOF_TORCHSCRIPT", "").strip()
            or os.getenv("NIVRA_ANTISPOOF_TORCHSCRIPT", "").strip()
            or os.getenv("VOXTRUST_ANTISPOOF_TORCHSCRIPT", "").strip()
        )
        self.model = None
        if self.path and torch is not None and Path(self.path).exists():
            self.model = torch.jit.load(self.path, map_location="cpu")
            self.model.eval()

    @property
    def available(self) -> bool:
        return self.model is not None

    def predict(self, y16: np.ndarray) -> ModelResult:
        if not self.available:
            return ModelResult(
                score=None,
                mode="NO_LEARNED_MODEL",
                detail="No anti-spoof checkpoint configured; learned synthetic probability unavailable.",
            )
        x = torch.from_numpy(np.asarray(y16, dtype=np.float32)).unsqueeze(0)
        with torch.inference_mode():
            out = self.model(x)
        if isinstance(out, (tuple, list)):
            out = out[0]
        out = out.detach().float().cpu()
        if out.ndim == 2 and out.shape[-1] == 2:
            score = torch.softmax(out, dim=-1)[0, 1].item()
        else:
            score = torch.sigmoid(out.reshape(-1)[0]).item()
        return ModelResult(
            score=float(np.clip(score, 0.0, 1.0)),
            mode="TORCHSCRIPT_ANTISPOOF",
            detail=f"Loaded anti-spoof model from {Path(self.path).name}",
        )
