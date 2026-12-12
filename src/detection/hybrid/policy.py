"""Combine the rule verdict with an ML probability.

The policy and its threshold are chosen on validation data only
(src/evaluation/experiments.py); this module just applies them.

  or            block if a blocking rule fired, or p >= threshold
  critical_ml   block on critical rules; otherwise block if p >= threshold,
                where a fired high/medium blocking rule halves the threshold
  weighted      block if 0.5 * rule_score + 0.5 * p >= threshold

A rule marked "enforce" in config/rules.json rejects under every policy.
"""
from __future__ import annotations

from src.detection.rules.engine import SEVERITY_ORDER

POLICIES = ("or", "critical_ml", "weighted")
RULE_SCORE = {"none": 0.0, "low": 0.2, "medium": 0.6, "high": 0.9, "critical": 1.0}


def score(rule_verdict: dict, probability: float, policy: str) -> float:
    """A score in [0, 1] comparable with the policy's threshold."""
    blocked = rule_verdict["label"] == 1
    if any(r.get("enforce") and r["action"] == "block" for r in rule_verdict["rules"]):
        return 1.0
    if policy == "or":
        return 1.0 if blocked else probability
    severity = max(
        (r["severity"] for r in rule_verdict["rules"] if r["action"] == "block"),
        key=SEVERITY_ORDER.get,
        default="none",
    )
    if policy == "critical_ml":
        if severity == "critical":
            return 1.0
        return min(1.0, 2 * probability) if blocked else probability
    if policy == "weighted":
        return 0.5 * RULE_SCORE[severity] + 0.5 * probability
    raise ValueError(f"unknown policy {policy!r}")


def decide(rule_verdict: dict, probability: float, policy: str, threshold: float) -> dict:
    combined = score(rule_verdict, probability, policy)
    label = int(combined >= threshold)
    reasons = [f"{r['id']} {r['explanation']}" for r in rule_verdict["rules"]]
    if label and rule_verdict["label"] == 0:
        reasons.append(f"The model rated this request {probability:.2f}, at or above the {threshold:.2f} threshold.")
    if not label and rule_verdict["label"] == 1:
        reasons.append(f"Rules flagged the request but the combined score {combined:.2f} is below {threshold:.2f}.")
    if not reasons:
        reasons.append("No rule fired and the model rated the request as benign.")
    return {"label": label, "score": combined, "policy": policy, "threshold": threshold, "reasons": reasons}
