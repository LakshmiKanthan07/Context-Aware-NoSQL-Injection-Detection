"""The online detector: parse -> context -> features -> rules -> ML -> hybrid."""
from __future__ import annotations

import time
import warnings
from urllib.parse import parse_qsl

import joblib
import numpy as np

from src.detection.hybrid.policy import decide
from src.detection.rules.engine import evaluate_context, evaluate_payload
from src.features.extract import context_features, payload_features
from src.preprocessing.context import analyse, endpoint_for_path
from src.preprocessing.parsing import expand_brackets, parse
from src.utils.config import MODEL_DIR

warnings.filterwarnings("ignore", message="X does not have valid feature names")


class Detector:
    def __init__(self):
        self.bundles = {}
        for config in ("context", "payload"):
            path = MODEL_DIR / f"detector_{config}.joblib"
            if not path.exists():
                raise FileNotFoundError(f"{path} missing. Run: python -m src.evaluation.experiments")
            self.bundles[config] = joblib.load(path)

    def _probability(self, config, features) -> float:
        bundle = self.bundles[config]
        row = np.array([[features[name] for name in bundle["feature_names"]]], dtype="float32")
        return float(bundle["model"].predict_proba(row)[0, 1])

    def analyse(self, request: dict, compare: bool = False) -> dict:
        """`compare` also runs the payload-only path (used by the dashboard)."""
        clock = [time.perf_counter()]

        def lap(name):
            clock.append(time.perf_counter())
            timings[name] = round((clock[-1] - clock[-2]) * 1000, 3)

        timings: dict = {}
        endpoint = request.get("endpoint") or endpoint_for_path(request.get("path", ""))
        raw = request.get("raw_body") or ""
        parsed = parse(raw)
        value = parsed.value
        query = request.get("query") or ""
        if query and isinstance(value, dict):
            pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=200)
            value = {**expand_brackets(pairs), **value}
        lap("parse_ms")
        findings = analyse(endpoint, value)
        duplicates = len(parsed.duplicate_keys)
        features = {**payload_features(value, raw, parsed.status, duplicates),
                    **context_features(endpoint, value, findings)}
        lap("features_ms")
        rules = evaluate_context(endpoint, value, raw, parsed.status, duplicates, findings)
        lap("rules_ms")
        probability = self._probability("context", features)
        lap("ml_ms")
        hybrid = self.bundles["context"]["hybrid"]
        decision = decide(rules, probability, hybrid["policy"], hybrid["threshold"])
        # Validity gate: input that cannot be read unambiguously is never forwarded.
        if parsed.status == "unparsed" or duplicates or not isinstance(value, dict):
            decision = {**decision, "label": 1,
                        "reasons": ["The body is not an unambiguous JSON object or form."] + decision["reasons"]}
        lap("hybrid_ms")
        timings["total_ms"] = round((clock[-1] - clock[0]) * 1000, 3)
        result = {
            "endpoint": endpoint,
            "parse_status": parsed.status,
            "parsed": value,
            "context": [{"kind": f.kind, "path": f.path, "detail": f.detail} for f in findings],
            "features": {k: v for k, v in features.items() if v},
            "rules": rules,
            "ml": {"model": self.bundles["context"]["model_name"], "probability": round(probability, 4),
                   "label": int(probability >= self.bundles["context"]["threshold"]),
                   "threshold": self.bundles["context"]["threshold"]},
            "decision": decision,
            "timings": timings,
        }
        if compare:
            bundle = self.bundles["payload"]
            p = self._probability("payload", features)
            payload_rules = evaluate_payload(value, raw, parsed.status, duplicates)
            policy = bundle["hybrid"]
            result["payload_only"] = {
                "model": bundle["model_name"], "ml_probability": round(p, 4),
                "ml_label": int(p >= bundle["threshold"]), "rules_label": payload_rules["label"],
                "hybrid_label": decide(payload_rules, p, policy["policy"], policy["threshold"])["label"],
            }
        return result
