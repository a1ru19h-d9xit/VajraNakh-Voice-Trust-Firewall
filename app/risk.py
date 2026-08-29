from __future__ import annotations

from typing import Any


def score_context(payload: Any, rules: dict[str, Any]) -> tuple[int, str]:
    score = 0
    amount = float(getattr(payload, "amount", 0) or 0)
    if amount >= float(rules["amount_high"]):
        score += 30
    elif amount >= float(rules["amount_medium"]):
        score += 15

    score += int(rules["new_beneficiary_weight"]) if payload.new_beneficiary else 0
    score += int(rules["privileged_action_weight"]) if payload.privileged_action else 0
    score += int(rules["unknown_device_weight"]) if payload.unknown_device else 0
    score += int(rules["unknown_caller_weight"]) if not payload.caller_known else 0
    score += int(rules["urgency_weight"]) if payload.urgency_language else 0
    score = min(100, max(0, int(score)))

    if score >= int(rules["critical_threshold"]):
        return score, "CRITICAL"
    if score >= int(rules["high_threshold"]):
        return score, "HIGH"
    if score >= int(rules["medium_threshold"]):
        return score, "MEDIUM"
    return score, "LOW"
