"""Build Dataset B: context-enriched requests derived from the corpus plus templates.

Labels describe the intent of the generating scenario, not the corpus label, for
reasons documented in docs/dataset.md. Records say where they came from
(`source`), so original and generated material are always distinguishable.
"""
from __future__ import annotations

import json
import random
import re
from urllib.parse import urlencode

from src.data import templates as T
from src.data.corpus import annotate
from src.features.extract import walk
from src.preprocessing.context import clean_key, load_schemas, type_name
from src.preprocessing.parsing import parse, url_decode
from src.utils.config import experiment_config

CREDENTIAL_ALIASES = {"user": "username", "username": "username", "login": "username", "password": "password", "pass": "password"}
OPERATOR_PRIORITY = [
    ("regex", {"$regex"}), ("logical", {"$or", "$and", "$nor"}),
    ("element", {"$exists", "$type", "$size", "$elemMatch", "$not", "$mod"}),
    ("membership", {"$in", "$nin"}), ("range", {"$gt", "$gte", "$lt", "$lte"}),
    ("ne_eq", {"$ne", "$eq", "&ne"}),
]


def attack_type_of(body) -> str:
    keys = {k for k, _, _ in walk(body) if k}
    if "$where" in keys:
        return "javascript"
    for name, operators in OPERATOR_PRIORITY:
        if keys & operators:
            return name
    return "javascript"


def encode_form(body: dict) -> str:
    """Bracket-notation form encoding, e.g. password[$ne]=x."""
    pairs = []

    def add(prefix, value):
        if isinstance(value, dict):
            for key, child in value.items():
                add(f"{prefix}[{key}]", child)
        elif isinstance(value, list):
            for child in value:
                add(f"{prefix}[]", child)
        else:
            text = {True: "true", False: "false", None: ""}.get(value, value) if isinstance(value, (bool, type(None))) else value
            pairs.append((prefix, text))

    for key, value in body.items():
        add(key, value)
    return urlencode(pairs)


def make_request(endpoint, body, label, origin, source, attack_type="none", hard=False, form=False) -> dict:
    spec = load_schemas()[endpoint]
    return {
        "endpoint": endpoint,
        "method": spec["method"],
        "path": spec["path"],
        "content_type": "application/x-www-form-urlencoded" if form else "application/json",
        "raw_body": encode_form(body) if form else json.dumps(body, ensure_ascii=False),
        "label": label,
        "origin": origin,
        "source": source,
        "attack_type": attack_type,
        "hard": int(hard),
    }


def _fill(value, r: random.Random, key=""):
    """Replace template slots and the corpus's give-away words with neutral values."""
    if isinstance(value, dict):
        if not value and key in ("age", "value", "id", "password", "user"):
            return r.randint(18, 60) if key in ("age", "value", "id") else T.password(r)
        return {clean_key(k): _fill(v, r, clean_key(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, r, key) for v in value]
    if isinstance(value, str):
        value = re.sub(r"(benign|malicious)\d*(password)?", lambda m: T.password(r) if m.group(2) else T.user(r), value, flags=re.I)
        return value.replace("{}", T.password(r) if key == "password" else r.choice(T.NAMES))
    return value


def corpus_sources(rows: list) -> dict:
    """Map usable corpus records to (endpoint, label, builder, attack_type)."""
    schema = load_schemas()
    out: dict = {"login": [], "search": [], "profile": [], "filter": []}
    excluded: dict = {}

    def skip(row, why):
        excluded[row["id"]] = why

    for row in rows:
        category = row["category"]
        parsed = parse(row["text"])
        body = parsed.value
        if category in ("not_mongodb", "server_code", "admin_command", "privilege_fields"):
            skip(row, category)
            continue
        if category in ("javascript_injection", "injection_string"):
            if isinstance(body, dict) and body and all(k.startswith("$") for k in body):
                out["filter"].append((row, 1, lambda r, b=body: {"filter": _fill(b, r)}, "javascript"))
                out["login"].append((row, 1, lambda r, b=body: {"username": T.user(r), **_fill(b, r)}, "javascript"))
            elif row["parse_status"] == "unparsed":
                text = url_decode(row["text"])
                out["login"].append((row, 1, lambda r, s=text: {"username": s, "password": T.password(r)}, "javascript"))
                out["search"].append((row, 1, lambda r, s=text: {"q": s}, "javascript"))
                out["profile"].append((row, 1, lambda r, s=text: {"name": s}, "javascript"))
            else:
                skip(row, "javascript record with no request form")
            continue
        if not isinstance(body, dict) or not body:
            skip(row, "no usable query object")
            continue
        keys = {clean_key(k) for k in body}
        credential = keys <= set(CREDENTIAL_ALIASES) | {"isAdmin"} and keys & set(CREDENTIAL_ALIASES)
        if category == "operator_query":
            if credential:
                out["login"].append(
                    (row, 1, lambda r, b=body: {CREDENTIAL_ALIASES.get(clean_key(k), k): _fill(v, r, CREDENTIAL_ALIASES.get(clean_key(k), k)) for k, v in b.items()}, attack_type_of(body))
                )
                continue
            if keys <= set(CREDENTIAL_ALIASES) | {"isAdmin", "$or", "$and", "$nor"}:
                # Reaches credential or privilege fields through a filter: not permitted.
                out["filter"].append((row, 1, lambda r, b=body: {"filter": _fill(b, r)}, attack_type_of(body)))
                continue
        fields = schema["filter"]["body"]["filter"]["fields"]
        if keys <= set(fields):
            request = {"filter": body}
            if not _violations("filter", request):
                out["filter"].append((row, 0, lambda r, b=body: {"filter": _fill(b, r)}, "none"))
                continue
        if category == "plain_values" and credential and not any(isinstance(v, list) for v in body.values()):
            out["login"].append(
                (row, 0, lambda r, b=body: {CREDENTIAL_ALIASES.get(clean_key(k), k): _fill(v, r, CREDENTIAL_ALIASES.get(clean_key(k), k)) for k, v in b.items()}, "none")
            )
            continue
        skip(row, f"{category}: fields {sorted(keys)} have no unambiguous endpoint")
    return {"usable": out, "excluded": excluded}


def _violations(endpoint, body) -> list:
    from src.preprocessing.context import analyse

    return analyse(endpoint, body)


def generate(config: dict | None = None) -> tuple:
    """Return (requests, corpus_exclusions)."""
    config = config or experiment_config()["traffic"]
    r = random.Random(config["seed"])
    rows = annotate()
    corpus = corpus_sources(rows)
    requests: list = []
    for endpoint in load_schemas():
        total = config["requests_per_endpoint"]
        n_attack = round(total * config["attack_share"])
        n_benign = total - n_attack
        n_hard = round(n_benign * config["hard_benign_share"])
        usable = corpus["usable"][endpoint]

        def from_corpus(label, count):
            pool = [u for u in usable if u[1] == label]
            if not pool:
                return 0
            made = min(count, 3 * len(pool))  # each record instantiated at most three times
            for i in range(made):
                row, _, build, attack = pool[i % len(pool)]
                requests.append(
                    make_request(endpoint, build(r), label, f"corpus:{row['family']}", "corpus", attack,
                                 form=endpoint == "login" and r.random() < 0.15)
                )
            return made

        used_attack = from_corpus(1, n_attack // 2)
        used_benign = from_corpus(0, n_benign // 5)

        def from_templates(items, count, label, hard):
            names = sorted(items)
            for i in range(count):
                name = names[i % len(names)]
                spec = items[name]
                attack, build = spec if label else ("none", spec)
                form = endpoint == "login" and r.random() < 0.15
                requests.append(make_request(endpoint, build(r), label, f"template:{name}", "generated", attack, hard, form))

        from_templates(T.ATTACKS[endpoint], n_attack - used_attack, 1, False)
        from_templates(T.BENIGN[endpoint], n_benign - n_hard - used_benign, 0, False)
        from_templates(T.HARD_BENIGN[endpoint], n_hard, 0, True)
    r.shuffle(requests)
    for i, request in enumerate(requests):
        request["id"] = i
    return requests, corpus["excluded"]


def signature(request: dict) -> str:
    """Endpoint + body shape with value types, used to keep look-alikes together."""

    def mask(value):
        if isinstance(value, dict):
            return {clean_key(k): mask(v) for k, v in value.items()}
        if isinstance(value, list):
            return sorted({json.dumps(mask(v), sort_keys=True) for v in value})
        return type_name(value)

    body = parse(request["raw_body"]).value
    return request["endpoint"] + "|" + json.dumps(mask(body), sort_keys=True)
