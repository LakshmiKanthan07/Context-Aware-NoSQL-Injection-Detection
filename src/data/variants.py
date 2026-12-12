"""Offline, label-preserving rewrites of requests for robustness testing.

They act only on locally generated records and are split by purpose:
  TRAINING    may be added to the training partition (augmentation)
  VALIDATION  used only while choosing thresholds
  EVALUATION  never seen during fitting or selection
Every variant keeps its parent's family, so it stays in the parent's partition.
"""
from __future__ import annotations

import json
import random
from urllib.parse import quote

from src.data.traffic import encode_form
from src.preprocessing.parsing import parse

SWAP = {"$ne": "$nin", "$gt": "$gte", "$gte": "$gt", "$lt": "$lte", "$in": "$ne", "$nin": "$ne", "$regex": "$ne", "$exists": "$ne", "$eq": "$in"}


def _body(request):
    body = parse(request["raw_body"]).value
    return body if isinstance(body, dict) else None


def _with(request, body, name, raw=None, form=False):
    return {
        **request,
        "raw_body": raw if raw is not None else (encode_form(body) if form else json.dumps(body, ensure_ascii=False)),
        "content_type": "application/x-www-form-urlencoded" if form else "application/json",
        "variant": name,
        "parent_id": request["id"],
    }


def _query_root(request, body):
    """The dict that is used as a MongoDB query."""
    if request["endpoint"] == "filter" and isinstance(body.get("filter"), dict):
        return body["filter"]
    return body


def _rebuild(request, body, query):
    return {**body, "filter": query} if request["endpoint"] == "filter" and "filter" in body else query


def _map_operators(value, fn):
    if isinstance(value, dict):
        out = {}
        for key, child in value.items():
            new_key, new_child = fn(key, _map_operators(child, fn))
            out[new_key] = new_child
        return out
    if isinstance(value, list):
        return [_map_operators(v, fn) for v in value]
    return value


# ----------------------------------------------------------------- training
def swap_operator(request, r):
    body = _body(request)

    def fn(key, value):
        if key not in SWAP:
            return key, value
        new = SWAP[key]
        if new in ("$in", "$nin"):
            value = value if isinstance(value, list) else [value]
        elif isinstance(value, list):
            value = value[0] if value else ""
        return new, value

    changed = _map_operators(body, fn) if body else None
    return _with(request, changed, "swap_operator") if changed and changed != body else None


def wrap_or(request, r):
    body = _body(request)
    if not body:
        return None
    query = _query_root(request, body)
    if not any(str(k).startswith("$") for k in json.dumps(query).split('"')):
        return None
    return _with(request, _rebuild(request, body, {"$or": [query, {"_id": None}]}), "wrap_or")


def to_form(request, r):
    body = _body(request)
    if not body or request["content_type"] != "application/json" or "$" not in request["raw_body"]:
        return None
    return _with(request, body, "form_encoding", form=True)


# ----------------------------------------------------------------- validation
def wrap_and(request, r):
    body = _body(request)
    if not body or "$" not in request["raw_body"]:
        return None
    return _with(request, _rebuild(request, body, {"$and": [_query_root(request, body)]}), "wrap_and")


def reorder_pad(request, r):
    body = _body(request)
    if not body:
        return None
    items = list(body.items())
    r.shuffle(items)
    items.append(("_", str(r.randint(10**9, 10**10))))
    return _with(request, dict(items), "reorder_extra_param")


# ----------------------------------------------------------------- evaluation only
def unseen_operator(request, r):
    """Express the same attack with operators the templates never use."""
    body = _body(request)
    replacements = {
        "$ne": lambda v: ("$not", {"$eq": v}),
        "$gt": lambda v: ("$not", {"$lte": v}),
        "$regex": lambda v: ("$not", {"$not": {"$regex": v}}),
        "$in": lambda v: ("$elemMatch", {"$in": v}),
        "$nin": lambda v: ("$not", {"$in": v}),
        "$exists": lambda v: ("$type", "string"),
        "$where": lambda v: ("$expr", {"$function": {"body": f"function() {{ return {v}; }}", "args": [], "lang": "js"}}),
    }

    def fn(key, value):
        return replacements[key](value) if key in replacements else (key, value)

    changed = _map_operators(body, fn) if body else None
    return _with(request, changed, "unseen_operator") if changed and changed != body else None


def deep_nesting(request, r):
    body = _body(request)
    if not body or "$" not in request["raw_body"]:
        return None
    query = _query_root(request, body)
    return _with(request, _rebuild(request, body, {"$nor": [{"$nor": [{"$and": [query]}]}]}), "deep_nesting")


def unicode_escape(request, r):
    if "$" not in request["raw_body"] or request["content_type"] != "application/json":
        return None
    return _with(request, None, "unicode_escape", raw=request["raw_body"].replace("$", "\\u0024"))


def double_url_encoding(request, r):
    body = _body(request)
    if not body or "$" not in request["raw_body"]:
        return None
    return _with(request, None, "double_url_encoding", raw=quote(encode_form(body), safe=""), form=True)


def obfuscate_breakout(request, r):
    """Inline comments and tabs inside JavaScript-looking strings."""
    body = _body(request)
    if not body or request["attack_type"] != "javascript":
        return None

    def mangle(value):
        if isinstance(value, dict):
            return {k: mangle(v) for k, v in value.items()}
        if isinstance(value, list):
            return [mangle(v) for v in value]
        if isinstance(value, str) and any(c in value for c in "';=("):
            return value.replace("||", "|\t|".replace("\t", "") + "/**/").replace(" ", "/**/").replace("==", "/**/==/**/")
        return value

    changed = mangle(body)
    return _with(request, changed, "comment_obfuscation") if changed != body else None


def move_context(request, r):
    """The same operator object sent to a different endpoint's field."""
    body = _body(request)
    if not body:
        return None
    operators = [v for v in body.values() if isinstance(v, dict) and v and all(k.startswith("$") for k in v)]
    if not operators:
        return None
    target = r.choice([e for e in ("login", "profile", "search") if e != request["endpoint"]])
    new_body = {"login": {"username": "alice", "password": operators[0]},
                "profile": {"bio": operators[0]}, "search": {"q": operators[0]}}[target]
    paths = {"login": ("POST", "/api/login"), "profile": ("PUT", "/api/profile"), "search": ("POST", "/api/search")}
    out = _with(request, new_body, "context_move")
    out["endpoint"], (out["method"], out["path"]) = target, paths[target]
    return out


TRAINING = (swap_operator, wrap_or, to_form)
VALIDATION = (wrap_and, reorder_pad)
EVALUATION = (unseen_operator, deep_nesting, unicode_escape, double_url_encoding, obfuscate_breakout, move_context)


def expand(requests: list, transforms, seed: int, only_attacks: bool = True, limit: int | None = None) -> list:
    r = random.Random(seed)
    out = []
    for transform in transforms:
        made = []
        for request in requests:
            if only_attacks and request["label"] != 1:
                continue
            variant = transform(request, r)
            if variant is not None:
                made.append(variant)
        if limit and len(made) > limit:
            made = r.sample(made, limit)
        out.extend(made)
    return out
