"""Feature extraction. Pure Python so the same code runs in the sidecar and in Spark.

Feature groups (used for the payload-only / context-aware comparison and ablation):
  structure  shape and text of the query object          (payload-only)
  operator   which MongoDB operators appear              (payload-only)
  endpoint   which endpoint received it                  (context)
  paramtype  disagreement with declared parameter types  (context)
  placement  whether operators/fields are allowed there  (context)
"""
from __future__ import annotations

import json
import re

from src.preprocessing.context import JS_OPERATORS, analyse, clean_key, load_schemas
from src.preprocessing.parsing import url_decode

OPERATOR_FAMILIES = {
    "comparison": {"$eq", "$ne", "$gt", "$gte", "$lt", "$lte"},
    "membership": {"$in", "$nin", "$all"},
    "logical": {"$and", "$or", "$not", "$nor"},
    "regex": {"$regex", "$options"},
    "javascript": JS_OPERATORS,
    "evaluation": {"$expr", "$mod", "$text", "$jsonSchema"},
    "element": {"$exists", "$type", "$size", "$elemMatch"},
}
KNOWN = set().union(*OPERATOR_FAMILIES.values())

JS_BREAKOUT = re.compile(
    r"""('\s*(\|\||&&)\s*['"\w]|"\s*(\|\||&&)\s*['"\w]|;\s*(return|var|while|for|sleep)\b|"""
    r"""\bthis\.\w+|\bsleep\s*\(|\bfunction\s*\(|\bwhile\s*\(|\breturn\s+(true|1)\b|"""
    r"""\|\|\s*1\s*==\s*1|\b1\s*==\s*1\b|\bdb\.\w+(?:\.\w+)?\s*\()""",
    re.I,
)
UNSAFE_REGEX = re.compile(r"^\^?\(?\.[*+]\)?\$?$|^\^$|\([^)]*[+*]\)[+*{]|^\^?\.\{|^\^?\\?[wWsSdD][*+]\$?$")
OPERATOR_TEXT = re.compile(r"\{\s*['\"]?\$[A-Za-z]+['\"]?\s*:|\[\$[A-Za-z]+\]|\$where|\$ne\b|\$gt\b|\$regex\b")


def walk(value, depth=0):
    """Yield (key, value, depth) for every node; key is None for list items."""
    if depth > 64:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            yield clean_key(key), child, depth + 1
            yield from walk(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            yield None, child, depth + 1
            yield from walk(child, depth + 1)


def canonical_text(obj, raw: str) -> str:
    """Representation-independent text, so spacing and escaping do not matter."""
    if obj is None:
        return raw
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def payload_features(obj, raw: str = "", status: str = "json", duplicates: int = 0) -> dict:
    nodes = list(walk(obj))
    operators = [k for k, _, _ in nodes if k is not None and k.startswith("$")]
    strings = [v for _, v, _ in nodes if isinstance(v, str)]
    if obj is None:
        strings = [raw]
        operators = re.findall(r"\$[A-Za-z]+", raw)
    elif isinstance(obj, str):
        strings = [obj]
    text = canonical_text(obj, raw)
    # Look through percent-encoding before judging what a string says.
    strings = [url_decode(v) for v in strings]
    operands = [(k, v) for k, v, _ in nodes if k is not None and k.startswith("$")]
    patterns = [v for k, v in operands if k == "$regex" and isinstance(v, str)]
    length = len(text)
    features = {
        "structure.length": length,
        "structure.parse_ok": int(status != "unparsed"),
        "structure.depth": max((d for _, _, d in nodes), default=0),
        "structure.n_keys": sum(1 for k, _, _ in nodes if k is not None),
        "structure.n_nodes": len(nodes),
        "structure.n_objects": sum(1 for _, v, _ in nodes if isinstance(v, dict)),
        "structure.n_arrays": sum(1 for _, v, _ in nodes if isinstance(v, list)),
        "structure.n_strings": len(strings),
        "structure.n_numbers": sum(1 for _, v, _ in nodes if isinstance(v, (int, float)) and not isinstance(v, bool)),
        "structure.n_booleans": sum(1 for _, v, _ in nodes if isinstance(v, bool)),
        "structure.n_nulls": sum(1 for _, v, _ in nodes if v is None),
        "structure.n_empty_strings": sum(1 for v in strings if v == ""),
        "structure.max_string_len": max((len(v) for v in strings), default=0),
        "structure.special_ratio": (sum(not c.isalnum() and not c.isspace() for c in "".join(strings)) / max(1, len("".join(strings)))),
        "structure.js_breakout": sum(1 for v in strings if JS_BREAKOUT.search(v)),
        "structure.operator_text": sum(1 for v in strings if OPERATOR_TEXT.search(v)),
        "structure.duplicate_keys": duplicates,
        "operator.total": len(operators),
        "operator.distinct": len(set(operators)),
        "operator.unknown": sum(1 for op in operators if op not in KNOWN),
        "operator.empty_operand": sum(1 for _, v in operands if v == "" or v is None),
        "operator.unsafe_regex": sum(1 for p in patterns if UNSAFE_REGEX.search(p)),
    }
    for family, members in OPERATOR_FAMILIES.items():
        features[f"operator.{family}"] = sum(1 for op in operators if op in members)
    return features


def context_features(endpoint: str, obj, findings=None) -> dict:
    findings = analyse(endpoint, obj) if findings is None else findings
    counts: dict = {}
    for finding in findings:
        counts[finding.kind] = counts.get(finding.kind, 0) + 1
    schemas = load_schemas()
    features = {f"endpoint.{name}": int(name == endpoint) for name in schemas}
    paramtype = (
        "type_mismatch", "object_where_primitive_expected", "array_where_primitive_expected",
        "unknown_parameter", "missing_required", "too_long",
    )
    placement = (
        "operator_where_primitive_expected", "operator_not_allowed",
        "field_not_queryable", "operand_type_mismatch",
    )
    features.update({f"paramtype.{kind}": counts.get(kind, 0) for kind in paramtype})
    features.update({f"placement.{kind}": counts.get(kind, 0) for kind in placement})
    body = obj if isinstance(obj, dict) else {}
    declared = schemas.get(endpoint, {}).get("body", {})
    features["paramtype.n_params"] = len(body)
    features["paramtype.n_declared"] = sum(1 for k in body if clean_key(k) in declared)
    return features


FEATURE_GROUP_NAMES = ("structure", "operator", "endpoint", "paramtype", "placement")
PAYLOAD_GROUPS = ("structure", "operator")
CONTEXT_GROUPS = ("structure", "operator", "endpoint", "paramtype", "placement")


def feature_names(groups) -> list:
    sample = {**payload_features({}), **context_features("login", {})}
    return [name for name in sample if name.split(".", 1)[0] in groups]
