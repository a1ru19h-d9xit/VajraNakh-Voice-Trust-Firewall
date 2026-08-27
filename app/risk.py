from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Optional

import numpy as np

from .audio import AudioFeatures


@dataclass
class Context:
    transaction_amount: float = 0.0
    new_beneficiary: bool = False
    privileged_action: bool = False
    unknown_device: bool = False
    caller_known: bool = True
    urgency_language: bool = False


@dataclass
class RiskResult:
    overall_risk: int
    classification: str
    recommended_action: str
    confidence: float
    forensic_anomaly: float
    learned_spoof_probability: Optional[float]
    speaker_match: Optional[float]
    context_risk: float
    quality_score: float
    insufficient_evidence: bool
    reasons: list[str]
    model_mode: str

    def to_dict(self):
        return asdict(self)


def forensic_anomaly_proxy(f: AudioFeatures) -> float:
    """
    Explicitly heuristic, interpretable anomaly proxy.
    It is NOT a trained deepfake probability.
    """
    low_pitch_var = np.clip((0.055 - f.pitch_cv) / 0.055, 0.0, 1.0) if f.pitch_hz else 0.35
    low_centroid_var = np.clip((180.0 - f.spectral_centroid_std_hz) / 180.0, 0.0, 1.0)
    flatness_extreme = np.clip(abs(f.spectral_flatness - 0.12) / 0.22, 0.0, 1.0)
    low_delta = np.clip((1.15 - f.mfcc_delta_std) / 1.15, 0.0, 1.0)
    low_dynamic = np.clip((7.0 - f.dynamic_range_db) / 7.0, 0.0, 1.0)
    clipping = np.clip(f.clipping_ratio * 25.0, 0.0, 1.0)
    raw = (
        0.25 * low_pitch_var
        + 0.20 * low_centroid_var
        + 0.15 * flatness_extreme
        + 0.20 * low_delta
        + 0.12 * low_dynamic
        + 0.08 * clipping
    )
    return float(np.clip(raw * (0.55 + 0.45 * f.quality_score), 0.0, 1.0))


def context_score(c: Context) -> float:
    score = 0.0
    if c.transaction_amount >= 10_000_000:
        score += 0.50
    elif c.transaction_amount >= 2_500_000:
        score += 0.38
    elif c.transaction_amount >= 500_000:
        score += 0.25
    elif c.transaction_amount >= 100_000:
        score += 0.12
    if c.new_beneficiary:
        score += 0.18
    if c.privileged_action:
        score += 0.20
    if c.unknown_device:
        score += 0.12
    if not c.caller_known:
        score += 0.08
    if c.urgency_language:
        score += 0.08
    return float(np.clip(score, 0.0, 1.0))


def fuse_risk(
    features: AudioFeatures,
    context: Context,
    learned_spoof: Optional[float],
    speaker_match: Optional[float],
    model_mode: str,
) -> RiskResult:
    anomaly = forensic_anomaly_proxy(features)
    ctx = context_score(context)
    reasons: list[str] = []

    insufficient = (not features.usable_speech) or features.quality_score < 0.22
    if insufficient:
        reasons.append("Insufficient clean speech for a confident audio decision")

    if learned_spoof is not None:
        learned_spoof = float(np.clip(learned_spoof, 0.0, 1.0))
        audio_risk = 0.78 * learned_spoof + 0.22 * anomaly
        if learned_spoof >= 0.75:
            reasons.append("Anti-spoof model reports strong synthetic/manipulation evidence")
        elif learned_spoof >= 0.55:
            reasons.append("Anti-spoof model reports elevated synthetic/manipulation evidence")
    else:
        audio_risk = min(0.60, anomaly * 0.65)
        if anomaly >= 0.65:
            reasons.append("Experimental audio-forensics features are anomalous")

    identity_risk = 0.0
    targeted_clone_signal = False
    if speaker_match is not None:
        speaker_match = float(np.clip(speaker_match, -1.0, 1.0))
        identity_risk = float(np.clip((0.86 - speaker_match) / 0.30, 0.0, 1.0))
        if speaker_match < 0.62:
            reasons.append("Current speaker differs from the enrolled voice profile")
        elif speaker_match > 0.90 and learned_spoof is not None and learned_spoof > 0.72:
            reasons.append("High identity match plus high spoof evidence is consistent with targeted voice cloning")
            targeted_clone_signal = learned_spoof >= 0.85 and ctx >= 0.50

    risk = 0.54 * audio_risk + 0.20 * identity_risk + 0.26 * ctx

    if insufficient and ctx >= 0.45:
        risk = max(risk, 0.62)
        reasons.append("Sensitive action requested while voice evidence is uncertain")

    if ctx >= 0.72 and audio_risk >= 0.42:
        risk = max(risk, 0.80)
        reasons.append("Voice concern coincides with high-risk transaction context")

    # A strong spoof score that still matches the enrolled speaker can be more
    # dangerous than a simple identity mismatch: it is compatible with a
    # targeted clone of the trusted speaker. Escalate only when meaningful
    # transaction/privilege context is also present.
    if targeted_clone_signal:
        risk = max(risk, 0.82)

    risk = float(np.clip(risk, 0.0, 1.0))
    score = int(round(risk * 100))

    if score >= 80:
        classification = "CRITICAL"
        action = "BLOCK_OR_PAUSE_AND_REQUIRE_INDEPENDENT_VERIFICATION"
    elif score >= 60:
        classification = "HIGH"
        action = "REQUIRE_STEP_UP_AUTHENTICATION_AND_INDEPENDENT_VERIFICATION"
    elif score >= 30:
        classification = "ELEVATED"
        action = "CONTINUE_WITH_ENHANCED_MONITORING"
    else:
        classification = "LOW"
        action = "CONTINUE"

    if ctx >= 0.72 and score < 60:
        score = 60
        classification = "HIGH"
        action = "REQUIRE_STEP_UP_AUTHENTICATION_AND_INDEPENDENT_VERIFICATION"
        reasons.append("High-impact action requires independent verification regardless of voice score")

    confidence = float(np.clip(features.quality_score * (0.95 if learned_spoof is not None else 0.58), 0.0, 1.0))
    if not reasons:
        reasons.append("No strong risk signal detected in the current analysis window")

    return RiskResult(
        overall_risk=score,
        classification=classification,
        recommended_action=action,
        confidence=confidence,
        forensic_anomaly=anomaly,
        learned_spoof_probability=learned_spoof,
        speaker_match=speaker_match,
        context_risk=ctx,
        quality_score=features.quality_score,
        insufficient_evidence=insufficient,
        reasons=reasons[:4],
        model_mode=model_mode,
    )
