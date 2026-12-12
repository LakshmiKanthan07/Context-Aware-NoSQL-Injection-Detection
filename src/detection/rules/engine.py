"""Explainable, configurable rules (config/rules.json)."""
from __future__ import annotations

import json
from functools import lru_cache

from src.features.extract import JS_BREAKOUT, OPERATOR_TEXT, UNSAFE_REGEX, walk
from src.preprocessing.context import JS_OPERATORS, analyse, load_schemas
from src.preprocessing.parsing import url_decode
from src.utils.config import CONFIG_DIR

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@lru_cache(maxsize=1)
def load_rules() -> dict:
    with open(CONFIG_DIR / "rules.json", encoding="utf-8") as handle:
        return json.load(handle)


def _payload_matches(obj, raw, status, duplicates, limits) -> dict:
    """Conditions that need no endpoint knowledge: rule name -> list of (path, detail)."""
    nodes = list(walk(obj))
    matches: dict = {}

    def add(name, path, detail):
        matches.setdefault(name, []).append((path, detail))

    strings = [v for _, v, _ in nodes if isinstance(v, str)]
    if obj is None or isinstance(obj, str):
        strings = [raw if obj is None else obj]
        for op in JS_OPERATORS:
            if op in raw:
                add("server_side_javascript", op, f"{op} in unparsed text")
    for key, value, _ in nodes:
        if key in JS_OPERATORS:
            add("server_side_javascript", key, f"{key} present")
        if key and key.startswith("$"):
            add("any_query_operator", key, f"{key} present")
        if key == "$regex" and isinstance(value, str) and UNSAFE_REGEX.search(value):
            add("unsafe_regex", key, f"pattern {value!r}")
    for value in (url_decode(v) for v in strings):
        if JS_BREAKOUT.search(value):
            add("javascript_injection_string", "string value", repr(value[:80]))
        elif OPERATOR_TEXT.search(value):
            add("operator_text_in_string", "string value", repr(value[:80]))
    depth = max((d for _, _, d in nodes), default=0)
    if depth > limits["max_depth"]:
        add("excessive_nesting", "body", f"depth {depth}")
    if status == "unparsed" or len(raw) > limits["max_raw_length"]:
        add("invalid_input", "body", "not parseable" if status == "unparsed" else f"{len(raw)} characters")
    if duplicates:
        add("duplicate_keys", "body", f"{duplicates} repeated key(s)")
    return matches


_FINDING_TO_RULE = {
    "operator_where_primitive_expected": "object_where_primitive_expected",
    "object_where_primitive_expected": "object_where_primitive_expected",
    "array_where_primitive_expected": "primitive_type_mismatch",
    "operator_not_allowed": "operator_not_allowed_here",
    "operand_type_mismatch": "operator_not_allowed_here",
    "field_not_queryable": "field_not_queryable",
    "type_mismatch": "primitive_type_mismatch",
    "unknown_parameter": "unknown_parameter",
    "too_long": "invalid_input",
}


def _triggered(rule_list, matches) -> list:
    out = []
    for rule in rule_list:
        hits = matches.get(rule["name"])
        if rule["enabled"] and hits:
            out.append(
                {
                    "id": rule["id"],
                    "name": rule["name"],
                    "severity": rule["severity"],
                    "action": rule["action"],
                    "enforce": bool(rule.get("enforce")),
                    "explanation": rule["description"],
                    "evidence": [{"path": p, "detail": d} for p, d in hits[:5]],
                }
            )
    return out


def _verdict(triggered: list) -> dict:
    severity = max((t["severity"] for t in triggered), key=SEVERITY_ORDER.get, default="none")
    return {
        "label": int(any(t["action"] == "block" for t in triggered)),
        "severity": severity,
        "rules": triggered,
    }


def evaluate_context(endpoint, obj, raw="", status="json", duplicates=0, findings=None) -> dict:
    config = load_rules()
    matches = _payload_matches(obj, raw, status, duplicates, config["limits"])
    findings = analyse(endpoint, obj) if findings is None else findings
    privileged = {name.lower() for name in config.get("privilege_fields", [])}
    for finding in findings:
        name = _FINDING_TO_RULE.get(finding.kind)
        if name:
            matches.setdefault(name, []).append((finding.path, finding.detail))
        if (finding.kind == "unknown_parameter" and load_schemas().get(endpoint, {}).get("write")
                and finding.path.split(".")[-1].lower() in privileged):
            matches.setdefault("privilege_field_on_write", []).append((finding.path, "privilege-like field not in the write schema"))
    return _verdict(_triggered(config["context_rules"], matches))


def evaluate_payload(obj, raw="", status="json", duplicates=0) -> dict:
    config = load_rules()
    matches = _payload_matches(obj, raw, status, duplicates, config["limits"])
    return _verdict(_triggered(config["payload_rules"], matches))
