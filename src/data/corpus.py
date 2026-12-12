"""The base-paper corpus: loading, structural families and a documented label audit.

The raw file is only read. The audit never changes a label; it adds a category
describing what each record actually is, so that the contextual dataset can be
built from records that are meaningful as HTTP request content.
"""
from __future__ import annotations

import json
import re
from collections import Counter

from src.features.extract import JS_BREAKOUT, walk
from src.preprocessing.context import JS_OPERATORS, clean_key
from src.preprocessing.parsing import parse, url_decode
from src.utils.config import ROOT, experiment_config

TOKEN = re.compile(r"\$?\w+|[^\w\s]")


def load_corpus() -> list:
    path = ROOT / experiment_config()["dataset_file"]
    if not path.exists():
        raise FileNotFoundError(f"Base dataset missing: {path}. See docs/dataset.md.")
    with open(path, encoding="utf-8") as handle:
        rows = json.load(handle)
    return [{"id": i, "text": r["text"], "label": int(r["label"])} for i, r in enumerate(rows)]


def _mask(value):
    if isinstance(value, dict):
        return {(clean_key(k) if k.startswith("$") else "F"): _mask(v) for k, v in value.items()}
    if isinstance(value, list):
        return sorted({json.dumps(_mask(v), sort_keys=True) for v in value})
    return "L"


def skeleton(text: str) -> str:
    """Structure with literals and field names removed; operators are kept."""
    parsed = parse(text)
    if parsed.ok and isinstance(parsed.value, (dict, list)) and parsed.value:
        return json.dumps(_mask(parsed.value), sort_keys=True)
    masked = url_decode(text).lower()
    masked = re.sub(r"\d+", "0", masked)
    return "raw:" + re.sub(r"\s+", "", masked)


def jaccard(a: str, b: str) -> float:
    x, y = set(TOKEN.findall(a)), set(TOKEN.findall(b))
    return len(x & y) / len(x | y) if x | y else 1.0


def families(texts: list, threshold: float) -> list:
    """Union records that share a skeleton or are near-duplicates."""
    parent = list(range(len(texts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i, j):
        parent[find(i)] = find(j)

    first: dict = {}
    for i, text in enumerate(texts):
        union(i, first.setdefault(skeleton(text), i))
    for i in range(len(texts)):
        for j in range(i + 1, len(texts)):
            if find(i) != find(j) and jaccard(texts[i], texts[j]) > threshold:
                union(i, j)
    ids: dict = {}
    return [ids.setdefault(find(i), len(ids)) for i in range(len(texts))]


def audit_category(text: str) -> str:
    stripped = text.strip()
    decoded = url_decode(stripped)
    if re.match(r"(SELECT\s|PartitionKey\s)", stripped, re.I):
        return "not_mongodb"
    if re.search(r"req\.(query|params|body)|request\.(GET|POST)", stripped):
        return "server_code"
    parsed = parse(stripped)
    nodes = list(walk(parsed.value))
    keys = {k for k, _, _ in nodes if k}
    structured = parsed.ok and isinstance(parsed.value, dict)
    # Code is judged on the string values of a parsed query, or on the whole
    # text when it does not parse (so "db.users.find(" alone is not injection).
    code = [url_decode(v) for _, v, _ in nodes if isinstance(v, str)] if structured else [decoded]
    if keys & JS_OPERATORS or any(JS_BREAKOUT.search(c) or "$where" in c for c in code):
        return "javascript_injection"
    if "roles" in keys:
        return "privilege_fields"
    if any(k.startswith(("$", "&")) for k in keys):
        return "operator_query"
    if parsed.status == "shell" and not re.search(r"\.\s*find\w*\s*\(", stripped):
        return "admin_command"
    if structured:
        return "plain_values"
    return "admin_command" if decoded.startswith("db.") else "injection_string"


def annotate(rows: list | None = None) -> list:
    rows = load_corpus() if rows is None else rows
    fam = families([r["text"] for r in rows], experiment_config()["near_duplicate_jaccard"])
    out = []
    for row, family in zip(rows, fam):
        parsed = parse(row["text"])
        out.append(
            {**row, "family": family, "parse_status": parsed.status,
             "skeleton": skeleton(row["text"]), "category": audit_category(row["text"])}
        )
    return out


def statistics(rows: list) -> dict:
    """Experiment 1 numbers, all measured from the file."""
    texts = [r["text"] for r in rows]
    operators = Counter()
    for text in texts:
        operators.update(re.findall(r"\$[A-Za-z]+", url_decode(text)))
    lengths = sorted(len(t) for t in texts)
    by_text: dict = {}
    for r in rows:
        by_text.setdefault(r["text"], []).append(r["label"])
    by_skeleton: dict = {}
    for r in rows:
        by_skeleton.setdefault(skeleton(r["text"]), []).append(r["label"])
    mixed = {k: v for k, v in by_skeleton.items() if len(set(v)) > 1}
    threshold = experiment_config()["near_duplicate_jaccard"]
    unique = list(by_text)
    near = [
        (i, j)
        for i in range(len(unique))
        for j in range(i + 1, len(unique))
        if jaccard(unique[i], unique[j]) > threshold
    ]
    involved = {i for pair in near for i in pair}
    word = [r for r in rows if re.search(r"benign|malicious", r["text"], re.I)]
    agree = sum(
        r["label"] == (1 if re.search("malicious", r["text"], re.I) else 0) for r in word
    )
    return {
        "records": len(rows),
        "benign": sum(r["label"] == 0 for r in rows),
        "malicious": sum(r["label"] == 1 for r in rows),
        "missing_text": sum(not str(t).strip() for t in texts),
        "unique_texts": len(by_text),
        "exact_duplicate_records": len(rows) - len(by_text),
        "texts_with_conflicting_labels": sum(len(set(v)) > 1 for v in by_text.values()),
        "records_with_conflicting_labels": sum(len(v) for v in by_text.values() if len(set(v)) > 1),
        "near_duplicate_pairs_over_threshold": len(near),
        "unique_texts_with_a_near_duplicate": len(involved),
        "jaccard_threshold": threshold,
        "structural_skeletons": len(by_skeleton),
        "skeletons_with_both_labels": len(mixed),
        "records_in_mixed_skeletons": sum(len(v) for v in mixed.values()),
        "max_accuracy_from_structure_alone": round(
            sum(max(Counter(v).values()) for v in by_skeleton.values()) / len(rows), 4
        ),
        "records_containing_benign_or_malicious_word": len(word),
        "share_where_that_word_matches_label": round(agree / len(word), 4) if word else None,
        "length_min": lengths[0],
        "length_median": lengths[len(lengths) // 2],
        "length_p95": lengths[int(len(lengths) * 0.95)],
        "length_max": lengths[-1],
        "operator_counts": dict(operators.most_common()),
    }
