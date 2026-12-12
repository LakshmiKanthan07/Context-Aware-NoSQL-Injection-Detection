"""Compare a request with the documented endpoint contract.

Every deviation is reported as a Finding; the rules engine and the contextual
features are both built from these, so there is one definition of "mismatch".
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache

from src.utils.config import CONFIG_DIR

JS_OPERATORS = {"$where", "$function", "$accumulator"}


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    detail: str


@lru_cache(maxsize=1)
def load_schemas() -> dict:
    with open(CONFIG_DIR / "endpoint_schemas.json", encoding="utf-8") as handle:
        return json.load(handle)["endpoints"]


@lru_cache(maxsize=1)
def _routes() -> dict:
    return {spec["path"]: name for name, spec in load_schemas().items()}


def endpoint_for_path(path: str) -> str | None:
    return _routes().get(str(path).split("?", 1)[0].rstrip("/").lower())


def clean_key(key: str) -> str:
    return key.split("#dup", 1)[0]


def type_name(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _type_matches(expected: str, value) -> bool:
    actual = type_name(value)
    if expected == "number":
        return actual in ("number", "integer")
    return actual == expected


def has_operator_key(value) -> bool:
    if isinstance(value, dict):
        return any(clean_key(k).startswith("$") or has_operator_key(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_operator_key(v) for v in value)
    return False


def _check_value(spec: dict, value, path: str, out: list):
    expected = spec["type"]
    if expected == "query":
        _check_query(spec, value, path, out)
        return
    if expected == "object":
        if not isinstance(value, dict):
            out.append(Finding("type_mismatch", path, f"expected object, got {type_name(value)}"))
            return
        for key, child in value.items():
            name = clean_key(key)
            where = f"{path}.{name}"
            if name.startswith("$"):
                out.append(Finding("operator_where_primitive_expected", where, f"operator {name}"))
            elif name in spec["fields"]:
                _check_value(spec["fields"][name], child, where, out)
            else:
                out.append(Finding("unknown_parameter", where, "field not in schema"))
        return
    if expected == "array":
        if isinstance(value, dict):
            _object_instead_of_value(value, path, expected, out)
        elif not isinstance(value, list):
            out.append(Finding("type_mismatch", path, f"expected array, got {type_name(value)}"))
        else:
            for i, item in enumerate(value):
                _check_value({"type": spec.get("items", "string")}, item, f"{path}[{i}]", out)
        return

    # Primitive field. Operators are legitimate only if the schema lists them.
    allowed = set(spec.get("operators", []))
    if isinstance(value, dict):
        names = [clean_key(k) for k in value]
        if allowed and names and all(n.startswith("$") for n in names):
            for key, operand in value.items():
                _check_operator(spec, allowed, clean_key(key), operand, f"{path}.{clean_key(key)}", out)
            return
        _object_instead_of_value(value, path, expected, out)
        return
    if isinstance(value, list):
        out.append(Finding("array_where_primitive_expected", path, f"expected {expected}, got array"))
        if has_operator_key(value):
            out.append(Finding("operator_where_primitive_expected", path, "operator inside array"))
        return
    if value is not None and not _type_matches(expected, value):
        out.append(Finding("type_mismatch", path, f"expected {expected}, got {type_name(value)}"))
    if isinstance(value, str) and len(value) > spec.get("max_length", 4096):
        out.append(Finding("too_long", path, f"{len(value)} characters"))


def _object_instead_of_value(value: dict, path: str, expected: str, out: list):
    operators = [clean_key(k) for k in value if clean_key(k).startswith("$")]
    if has_operator_key(value):
        detail = f"expected {expected}, got operator object {operators or '(nested)'}"
        out.append(Finding("operator_where_primitive_expected", path, detail))
    else:
        out.append(Finding("object_where_primitive_expected", path, f"expected {expected}, got object"))


def _check_operator(spec, allowed, name, operand, path, out):
    if name not in allowed:
        out.append(Finding("operator_not_allowed", path, f"{name} is not permitted on this field"))
        return
    expected = spec["type"]
    if name in ("$in", "$nin", "$all"):
        items = operand if isinstance(operand, list) else None
        if items is None or any(isinstance(v, (dict, list)) for v in items):
            out.append(Finding("operand_type_mismatch", path, f"{name} needs a flat list"))
        elif any(v is not None and not _type_matches(expected, v) for v in items):
            out.append(Finding("operand_type_mismatch", path, f"{name} items must be {expected}"))
    elif name == "$exists":
        if not isinstance(operand, bool):
            out.append(Finding("operand_type_mismatch", path, "$exists needs a boolean"))
    elif name == "$size":
        if type_name(operand) != "integer":
            out.append(Finding("operand_type_mismatch", path, "$size needs an integer"))
    elif name in ("$regex", "$options"):
        if not isinstance(operand, str):
            out.append(Finding("operand_type_mismatch", path, f"{name} needs a string"))
    elif isinstance(operand, (dict, list)) or (operand is not None and not _type_matches(expected, operand)):
        out.append(Finding("operand_type_mismatch", path, f"{name} needs a {expected}, got {type_name(operand)}"))


def _check_query(spec: dict, value, path: str, out: list, depth: int = 0):
    if not isinstance(value, dict):
        out.append(Finding("type_mismatch", path, f"expected query object, got {type_name(value)}"))
        return
    for key, child in value.items():
        name = clean_key(key)
        where = f"{path}.{name}"
        if name in spec.get("logical", []) and depth < 8:
            if not isinstance(child, list):
                out.append(Finding("operand_type_mismatch", where, f"{name} needs a list"))
                continue
            for i, item in enumerate(child):
                _check_query(spec, item, f"{where}[{i}]", out, depth + 1)
        elif name.startswith("$"):
            out.append(Finding("operator_not_allowed", where, f"{name} is not permitted at query level"))
        elif name in spec["fields"]:
            _check_value(spec["fields"][name], child, where, out)
        else:
            out.append(Finding("field_not_queryable", where, "field is not exposed to filtering"))


def analyse(endpoint: str, body) -> list:
    """Return the list of contract deviations for a parsed body at an endpoint."""
    schema = load_schemas().get(endpoint)
    if schema is None:
        return [Finding("unknown_endpoint", "", str(endpoint))]
    out: list = []
    if body is None:
        return out
    if not isinstance(body, dict):
        return [Finding("type_mismatch", "body", f"expected object, got {type_name(body)}")]
    fields = schema["body"]
    for key, value in body.items():
        name = clean_key(key)
        if name.startswith("$"):
            out.append(Finding("operator_where_primitive_expected", name, f"top-level operator {name}"))
        elif name in fields:
            _check_value(fields[name], value, name, out)
        else:
            out.append(Finding("unknown_parameter", name, "parameter not in schema"))
    for name, spec in fields.items():
        if spec.get("required") and name not in {clean_key(k) for k in body}:
            out.append(Finding("missing_required", name, "required parameter absent"))
    return out
