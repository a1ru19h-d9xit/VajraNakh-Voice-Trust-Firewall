import numpy as np
from app.detector import quality_metrics


def test_quality_metrics_for_tone():
    sr = 16000
    x = (0.1 * np.sin(2 * np.pi * 440 * np.arange(sr * 4) / sr)).astype("float32")
    m = quality_metrics(x, sr)
    assert 3.9 < m["duration_seconds"] < 4.1
    assert m["sample_rate"] == 16000
    assert m["rms"] > 0.05
    assert m["clipping_fraction"] == 0
