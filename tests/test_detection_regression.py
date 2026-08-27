import numpy as np
import pytest

from app.audio import cosine_similarity, extract_features, speaker_embedding
from app.evaluation import equal_error_rate, evaluate_detection
from app.risk import Context, fuse_risk


def _voice(sr=16000, seconds=3.0, f0=150.0, seed=7, noise=0.003):
    t = np.arange(int(sr * seconds), dtype=np.float64) / sr
    rng = np.random.default_rng(seed)
    envelope = 0.55 + 0.45 * np.sin(2 * np.pi * 2.8 * t) ** 2
    signal = envelope * (
        0.18 * np.sin(2 * np.pi * f0 * t)
        + 0.08 * np.sin(2 * np.pi * 2 * f0 * t)
        + 0.035 * np.sin(2 * np.pi * 3 * f0 * t)
    )
    signal += noise * rng.standard_normal(t.shape)
    return np.clip(signal, -0.95, 0.95).astype(np.float32)


@pytest.mark.parametrize("sr", [8000, 16000, 22050, 44100, 48000])
def test_feature_extraction_is_finite_across_common_sample_rates(sr):
    features = extract_features(_voice(sr=sr), sr)
    values = features.to_dict()
    assert features.duration_s >= 2.9
    assert 0.0 <= features.quality_score <= 1.0
    assert 0.0 <= features.clipping_ratio <= 1.0
    for key, value in values.items():
        if isinstance(value, (float, int)):
            assert np.isfinite(value), key


def test_short_or_silent_audio_is_treated_as_uncertain_not_authentic():
    silent = np.zeros(16000, dtype=np.float32)
    features = extract_features(silent, 16000)
    result = fuse_risk(features, Context(transaction_amount=5_000_000, privileged_action=True), None, None, "NO_LEARNED_MODEL")
    assert result.insufficient_evidence is True
    assert result.classification in {"HIGH", "CRITICAL"}
    assert any("uncertain" in reason.lower() or "insufficient" in reason.lower() for reason in result.reasons)


def test_high_impact_policy_never_relies_on_low_audio_risk_alone():
    features = extract_features(_voice(), 16000)
    context = Context(
        transaction_amount=25_000_000,
        new_beneficiary=True,
        privileged_action=True,
        unknown_device=True,
        caller_known=False,
        urgency_language=True,
    )
    result = fuse_risk(features, context, learned_spoof=0.05, speaker_match=0.98, model_mode="TEST_MODEL")
    assert result.overall_risk >= 60
    assert result.classification in {"HIGH", "CRITICAL"}
    assert "INDEPENDENT_VERIFICATION" in result.recommended_action or "BLOCK" in result.recommended_action


def test_strong_spoof_score_and_identity_match_raise_targeted_clone_risk():
    features = extract_features(_voice(), 16000)
    result = fuse_risk(
        features,
        Context(transaction_amount=10_000_000, privileged_action=True),
        learned_spoof=0.95,
        speaker_match=0.97,
        model_mode="TEST_MODEL",
    )
    assert result.classification == "CRITICAL"
    assert result.overall_risk >= 80
    assert "INDEPENDENT_VERIFICATION" in result.recommended_action
    assert any("targeted voice cloning" in reason.lower() for reason in result.reasons)


def test_mvp_speaker_embedding_is_stable_for_same_signal_but_not_claimed_biometric():
    a = speaker_embedding(_voice(seed=1, f0=155), 16000)
    b = speaker_embedding(_voice(seed=2, f0=155), 16000)
    c = speaker_embedding(_voice(seed=3, f0=230), 16000)
    same = cosine_similarity(a, b)
    different = cosine_similarity(a, c)
    assert same > 0.90
    assert same >= different


def test_eer_metrics_on_separable_scores():
    labels = [0, 0, 0, 1, 1, 1]
    scores = [0.05, 0.12, 0.20, 0.78, 0.90, 0.97]
    metrics = evaluate_detection(labels, scores, threshold=0.5)
    assert metrics.false_accept_rate == 0.0
    assert metrics.false_reject_rate == 0.0
    assert metrics.balanced_accuracy == 1.0
    assert metrics.eer <= 0.01
    eer, threshold = equal_error_rate(labels, scores)
    assert eer <= 0.01
    assert 0.0 <= threshold <= 1.0


def test_evaluation_rejects_invalid_or_one_class_data():
    with pytest.raises(ValueError):
        evaluate_detection([0, 0], [0.1, 0.2])
    with pytest.raises(ValueError):
        evaluate_detection([0, 1], [0.1, 1.2])
