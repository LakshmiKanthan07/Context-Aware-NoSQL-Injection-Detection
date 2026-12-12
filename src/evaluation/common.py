"""Shared data preparation for the experiments."""
from __future__ import annotations

import csv
import json
from functools import lru_cache

import numpy as np
import pandas as pd

from src.data import variants as V
from src.data.splits import group_split
from src.data.traffic import generate
from src.detection.rules.engine import evaluate_context, evaluate_payload
from src.features.extract import canonical_text, context_features, feature_names, payload_features
from src.preprocessing.context import analyse
from src.preprocessing.parsing import parse
from src.utils.config import AUGMENTED_DIR, PROCESSED_DIR, RESULTS_DIR, experiment_config

FEATURES = {
    "payload": feature_names(("structure", "operator")),
    "context": feature_names(("structure", "operator", "endpoint", "paramtype", "placement")),
}


class Table:
    """Requests plus everything computed from them, row-aligned."""

    def __init__(self, requests: list):
        self.requests = requests
        features, context_rules, payload_rules, texts = [], [], [], []
        for request in requests:
            raw = request["raw_body"]
            parsed = parse(raw)
            findings = analyse(request["endpoint"], parsed.value)
            duplicates = len(parsed.duplicate_keys)
            features.append(
                {**payload_features(parsed.value, raw, parsed.status, duplicates),
                 **context_features(request["endpoint"], parsed.value, findings)}
            )
            context_rules.append(evaluate_context(request["endpoint"], parsed.value, raw, parsed.status, duplicates, findings))
            payload_rules.append(evaluate_payload(parsed.value, raw, parsed.status, duplicates))
            texts.append(canonical_text(parsed.value, raw))
        self.X = pd.DataFrame(features).astype("float32")
        self.rules = {"context": context_rules, "payload": payload_rules}
        self.text = np.array(texts, dtype=object)
        self.y = np.array([r["label"] for r in requests])
        self.origin = np.array([r["origin"] for r in requests])
        self.endpoint = np.array([r["endpoint"] for r in requests])
        self.attack_type = np.array([r["attack_type"] for r in requests])

    def rule_labels(self, kind: str):
        return np.array([v["label"] for v in self.rules[kind]])

    def matrix(self, config_or_columns, mask=None):
        columns = FEATURES[config_or_columns] if isinstance(config_or_columns, str) else config_or_columns
        frame = self.X[columns]
        return frame if mask is None else frame[mask]

    def __len__(self):
        return len(self.requests)


@lru_cache(maxsize=1)
def dataset_b() -> Table:
    """The context-enriched request set (written to data/augmented/)."""
    requests, excluded = generate()
    AUGMENTED_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    with open(AUGMENTED_DIR / "context_requests.jsonl", "w", encoding="utf-8") as handle:
        for request in requests:
            handle.write(json.dumps(request, ensure_ascii=False) + "\n")
    with open(PROCESSED_DIR / "corpus_exclusions.json", "w", encoding="utf-8") as handle:
        json.dump(excluded, handle, indent=1)
    return Table(requests)


def split(table: Table, seed: int) -> dict:
    """Boolean masks for train / validation / test."""
    strata = [(e, int(y)) for e, y in zip(table.endpoint, table.y)]
    assigned = np.array(group_split(list(table.origin), strata, experiment_config()["split"], seed))
    return {name: assigned == name for name in ("train", "validation", "test")}


def variants_of(table: Table, mask, transforms, seed: int, only_attacks=True, limit=None) -> Table | None:
    chosen = [r for r, m in zip(table.requests, mask) if m]
    made = V.expand(chosen, transforms, seed, only_attacks, limit)
    return Table(made) if made else None


def write_csv(name: str, rows: list):
    folder = RESULTS_DIR / "csv"
    folder.mkdir(parents=True, exist_ok=True)
    columns = list(dict.fromkeys(k for row in rows for k in row))
    with open(folder / f"{name}.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def write_json(name: str, data):
    folder = RESULTS_DIR / "metrics"
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / f"{name}.json", "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, default=float)


def summarise(rows: list, keys: list, values=("accuracy", "precision", "recall", "f1", "fpr")) -> list:
    """Mean and standard deviation across seeds."""
    frame = pd.DataFrame(rows)
    present = [v for v in values if v in frame.columns]
    grouped = frame.groupby(keys, sort=False)[present].agg(["mean", "std"]).reset_index()
    grouped.columns = ["_".join(c).rstrip("_") for c in grouped.columns]
    return grouped.round(4).to_dict(orient="records")
