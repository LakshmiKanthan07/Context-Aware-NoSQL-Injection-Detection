"""Experiments 1-7 and 10. Run:  python -m src.evaluation.experiments [numbers...]

Experiment 8 (middleware latency) is scripts/latency_benchmark.js and
experiment 9 (Spark scalability) is src/bigdata/pipeline.py.
"""
from __future__ import annotations

import json
import platform
import sys
import time
import warnings
from datetime import datetime, timezone

import joblib
import numpy as np
import sklearn
import xgboost
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.pipeline import make_pipeline

from src.data import variants as V
from src.data.corpus import annotate, load_corpus, statistics
from src.detection.hybrid.policy import POLICIES, score
from src.detection.ml import models as M
from src.evaluation.common import FEATURES, Table, dataset_b, split, summarise, variants_of, write_csv, write_json
from src.evaluation.metrics import evaluate, family_bootstrap_f1_difference, mcnemar
from src.utils.config import MODEL_DIR, PROCESSED_DIR, experiment_config

CONFIG = experiment_config()
SEEDS = CONFIG["seeds"]
THRESHOLDS = np.round(np.arange(0.05, 0.96, 0.05), 2)
CONFIGS = ("payload", "context")


# ------------------------------------------------------------ shared fitting
class SeedRun:
    """Everything fitted for one seed: split, models, thresholds, hybrid policy."""

    def __init__(self, table: Table, seed: int):
        self.table, self.seed = table, seed
        self.masks = split(table, seed)
        train = self.masks["train"]
        validation = np.flatnonzero(self.masks["validation"])
        extra = variants_of(table, self.masks["validation"], V.VALIDATION, seed, limit=200)
        self.models, self.params, self.cv, self.threshold, self.hybrid, self.val_f1 = {}, {}, {}, {}, {}, {}
        self.policy_thresholds = {}
        for config in CONFIGS:
            for name in M.MODEL_NAMES:
                key = (config, name)
                model, params, cv_score = M.fit_select(
                    name, table.matrix(config, train), table.y[train], table.origin[train], seed, CONFIG["cv_folds"]
                )
                self.models[key], self.params[key], self.cv[key] = model, params, cv_score
                probabilities = M.probabilities(model, table.matrix(config, self.masks["validation"]))
                y = table.y[validation]
                rules = [table.rules[config][i] for i in validation]
                if extra is not None:
                    probabilities = np.r_[probabilities, M.probabilities(model, extra.matrix(config))]
                    y = np.r_[y, extra.y]
                    rules = rules + extra.rules[config]
                self.threshold[key], self.val_f1[key] = best_threshold(y, probabilities)
                options = []
                for policy in POLICIES:
                    scores = np.array([score(r, p, policy) for r, p in zip(rules, probabilities)])
                    threshold, f1 = best_threshold(y, scores)
                    self.policy_thresholds.setdefault(key, {})[policy] = threshold
                    options.append((f1, -evaluate(y, scores >= threshold)["fpr"], policy, threshold))
                best = max(options, key=lambda o: (round(o[0], 6), o[1]))
                self.hybrid[key] = {"policy": best[2], "threshold": float(best[3]), "validation_f1": best[0]}
        # Model family used wherever one model is needed: chosen on validation.
        self.best = {c: max(M.MODEL_NAMES, key=lambda n: round(self.val_f1[(c, n)], 4)) for c in CONFIGS}

    # predictions -----------------------------------------------------------
    def ml(self, table: Table, config: str, name: str | None = None, mask=None):
        key = (config, name or self.best[config])
        p = M.probabilities(self.models[key], table.matrix(config, mask))
        return (p >= self.threshold[key]).astype(int), p

    def hybrid_predict(self, table: Table, config: str, name: str | None = None, mask=None):
        key = (config, name or self.best[config])
        p = M.probabilities(self.models[key], table.matrix(config, mask))
        index = np.arange(len(table)) if mask is None else np.flatnonzero(mask)
        policy = self.hybrid[key]
        scores = np.array([score(table.rules[config][i], q, policy["policy"]) for i, q in zip(index, p)])
        return (scores >= policy["threshold"]).astype(int), scores

    def detectors(self, table: Table, mask=None) -> dict:
        """name -> predictions for the six headline detectors."""
        index = slice(None) if mask is None else mask
        out = {}
        for config in CONFIGS:
            out[f"rules_{config}"] = table.rule_labels(config)[index]
            out[f"ml_{config}"] = self.ml(table, config, mask=mask)[0]
            out[f"hybrid_{config}"] = self.hybrid_predict(table, config, mask=mask)[0]
        return out


def best_threshold(y, scores):
    results = []
    for t in THRESHOLDS:
        m = evaluate(y, scores >= t)
        results.append((round(m["f1"], 6), -m["fpr"], -abs(t - 0.5), t))
    best = max(results)
    return float(best[3]), float(best[0])


_RUNS: dict = {}


def runs() -> list:
    if not _RUNS:
        table = dataset_b()
        for seed in SEEDS:
            start = time.time()
            _RUNS[seed] = SeedRun(table, seed)
            print(f"  fitted seed {seed} in {time.time() - start:.1f}s", flush=True)
    return list(_RUNS.values())


# ------------------------------------------------------------ experiment 1
def experiment_01():
    rows = load_corpus()
    stats = statistics(rows)
    write_json("exp01_corpus_statistics", stats)
    write_csv("exp01_corpus_statistics", [{"statistic": k, "value": json.dumps(v) if isinstance(v, dict) else v} for k, v in stats.items()])
    write_csv("exp01_operator_counts", [{"operator": k, "count": v} for k, v in stats["operator_counts"].items()])
    annotated = annotate(rows)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    write_csv("exp01_audit_summary", [
        {"category": c, "benign_label": sum(r["category"] == c and r["label"] == 0 for r in annotated),
         "malicious_label": sum(r["category"] == c and r["label"] == 1 for r in annotated)}
        for c in sorted({r["category"] for r in annotated})
    ])
    with open(PROCESSED_DIR / "corpus_annotated.jsonl", "w", encoding="utf-8") as handle:
        for row in annotated:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    table = dataset_b()
    write_csv("exp01_context_dataset", [
        {"endpoint": e, "source": s, "label": l,
         "requests": sum(r["endpoint"] == e and r["source"] == s and r["label"] == l for r in table.requests),
         "families": len({r["origin"] for r in table.requests if r["endpoint"] == e and r["source"] == s and r["label"] == l})}
        for e in sorted(set(table.endpoint)) for s in ("corpus", "generated") for l in (0, 1)
    ])


# ------------------------------------------------------------ experiments 2 and 3
def corpus_cross_validation() -> list:
    """Dataset A: labels as published, payload only."""
    rows = annotate()
    table = Table([
        {"id": r["id"], "endpoint": "filter", "raw_body": r["text"], "label": r["label"],
         "origin": f"corpus:{r['family']}", "attack_type": "none"} for r in rows
    ])
    families = table.origin
    texts = np.array([r["text"] for r in rows], dtype=object)
    import re
    masked = np.array([re.sub(r"(?i)benign|malicious", "x", t) for t in texts], dtype=object)
    out = []
    for seed in SEEDS:
        splitters = {
            "grouped_by_family": list(StratifiedGroupKFold(5, shuffle=True, random_state=seed).split(table.X, table.y, families)),
            "random_rows_leaky": list(StratifiedKFold(5, shuffle=True, random_state=seed).split(table.X, table.y)),
        }
        for split_name, folds in splitters.items():
            predictions = {}
            for name in M.MODEL_NAMES:
                predicted = np.zeros(len(table), int)
                for train, test in folds:
                    model, grid = M.build(name, seed, table.y[train])
                    model.fit(table.matrix("payload").iloc[train], table.y[train])
                    predicted[test] = model.predict(table.matrix("payload").iloc[test])
                predictions[name] = predicted
            for label, source in (("tfidf_char_lr", texts), ("tfidf_char_lr_words_masked", masked)):
                predicted = np.zeros(len(table), int)
                for train, test in folds:
                    model = make_pipeline(
                        TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=1),
                        LogisticRegression(max_iter=3000, class_weight="balanced"),
                    )
                    model.fit(source[train], table.y[train])
                    predicted[test] = model.predict(source[test])
                predictions[label] = predicted
            for name, predicted in predictions.items():
                out.append({"dataset": "A_corpus_as_published", "split": split_name, "seed": seed,
                            "model": name, **evaluate(table.y, predicted)})
    return out


def headline_rows(config: str) -> list:
    out = []
    for run in runs():
        table, test = run.table, run.masks["test"]
        for name in M.MODEL_NAMES:
            predicted, p = run.ml(table, config, name, test)
            out.append({"dataset": "B_context_requests", "split": "grouped_by_family", "seed": run.seed,
                        "model": name, "features": config, "threshold": run.threshold[(config, name)],
                        "cv_f1": run.cv[(config, name)], "validation_f1": run.val_f1[(config, name)],
                        "selected_on_validation": int(run.best[config] == name),
                        "best_params": json.dumps(run.params[(config, name)]),
                        **evaluate(table.y[test], predicted, p)})
        model = make_pipeline(
            TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), min_df=2),
            LogisticRegression(max_iter=3000, class_weight="balanced"),
        )
        if config == "payload":
            train, validation = run.masks["train"], run.masks["validation"]
            model.fit(table.text[train], table.y[train])
            threshold, f1 = best_threshold(table.y[validation], model.predict_proba(table.text[validation])[:, 1])
            p = model.predict_proba(table.text[test])[:, 1]
            out.append({"dataset": "B_context_requests", "split": "grouped_by_family", "seed": run.seed,
                        "model": "tfidf_char_lr", "features": "payload_text", "threshold": threshold,
                        "validation_f1": f1, **evaluate(table.y[test], p >= threshold, p)})
    return out


def experiment_02():
    corpus = corpus_cross_validation()
    write_csv("exp02_payload_only_corpus", corpus)
    write_csv("exp02_payload_only_corpus_summary", summarise(corpus, ["split", "model"]))
    rows = headline_rows("payload")
    write_csv("exp02_payload_only_context_set", rows)
    write_csv("exp02_payload_only_context_set_summary", summarise(rows, ["features", "model"]))


def experiment_03():
    rows = headline_rows("context")
    write_csv("exp03_context_aware", rows)
    write_csv("exp03_context_aware_summary", summarise(rows, ["features", "model"]))
    paired, overlap = [], []
    for run in runs():
        table, test = run.table, run.masks["test"]
        for name in M.MODEL_NAMES:
            a, b = run.ml(table, "payload", name, test)[0], run.ml(table, "context", name, test)[0]
            y = table.y[test]
            paired.append({"seed": run.seed, "model": name,
                           "f1_payload": evaluate(y, a)["f1"], "f1_context": evaluate(y, b)["f1"],
                           "fpr_payload": evaluate(y, a)["fpr"], "fpr_context": evaluate(y, b)["fpr"],
                           **mcnemar(y, a, b), **family_bootstrap_f1_difference(y, a, b, table.origin[test], run.seed)})
        # How much of the test set repeats a feature vector seen in training?
        for config in CONFIGS:
            vectors = table.matrix(config).to_numpy()
            seen = {row.tobytes() for row in vectors[run.masks["train"]]}
            novel = np.array([row.tobytes() not in seen for row in vectors[test]])
            predicted = run.ml(table, config, mask=test)[0]
            y = table.y[test]
            overlap.append({"seed": run.seed, "features": config, "model": run.best[config],
                            "test_requests": int(test.sum()), "share_with_vector_seen_in_training": round(float(1 - novel.mean()), 4),
                            "f1_all": evaluate(y, predicted)["f1"],
                            "f1_unseen_vectors_only": evaluate(y[novel], predicted[novel])["f1"] if novel.any() else None,
                            "unseen_requests": int(novel.sum())})
    write_csv("exp03_payload_vs_context_significance", paired)
    write_csv("exp03_train_test_overlap", overlap)


# ------------------------------------------------------------ experiments 4 and 5
def experiment_04():
    rows = []
    for run in runs():
        table, test = run.table, run.masks["test"]
        for config in CONFIGS:
            rows.append({"dataset": "B_context_requests", "seed": run.seed, "rules": config,
                         **evaluate(table.y[test], table.rule_labels(config)[test])})
    corpus = load_corpus()
    annotated = annotate(corpus)
    as_table = Table([{"id": r["id"], "endpoint": "filter", "raw_body": r["text"], "label": r["label"],
                       "origin": f"corpus:{r['family']}", "attack_type": "none"} for r in annotated])
    rows.append({"dataset": "A_corpus_as_published", "seed": "all", "rules": "payload",
                 **evaluate(as_table.y, as_table.rule_labels("payload"))})
    write_csv("exp04_rules_only", rows)
    errors = []
    table = dataset_b()
    predicted = table.rule_labels("context")
    for i in np.flatnonzero(predicted != table.y):
        errors.append({"origin": table.origin[i], "endpoint": table.endpoint[i], "label": int(table.y[i]),
                       "rules": " ".join(r["id"] for r in table.rules["context"][i]["rules"]),
                       "example": table.requests[i]["raw_body"][:160]})
    unique = {}
    for e in errors:
        unique.setdefault(e["origin"], {**e, "count": 0})["count"] += 1
    write_csv("exp04_rule_errors_by_family", list(unique.values()))


def experiment_05():
    rows, tests, sensitivity = [], [], []
    for run in runs():
        table, test = run.table, run.masks["test"]
        y = table.y[test]
        predictions = run.detectors(table, test)
        for detector, predicted in predictions.items():
            kind, config = detector.split("_")
            key = (config, run.best[config])
            extra = {}
            if kind == "hybrid":
                extra = {"policy": run.hybrid[key]["policy"], "threshold": run.hybrid[key]["threshold"]}
            elif kind == "ml":
                extra = {"threshold": run.threshold[key]}
            rows.append({"seed": run.seed, "detector": kind, "features": config,
                         "model": run.best[config] if kind != "rules" else "", **extra, **evaluate(y, predicted)})
        # Reported for transparency only; the policy is chosen on validation.
        key = ("context", run.best["context"])
        p = M.probabilities(run.models[key], table.matrix("context", test))
        for policy in POLICIES:
            s = np.array([score(table.rules["context"][i], q, policy) for i, q in zip(np.flatnonzero(test), p)])
            threshold = run.hybrid[key]["threshold"] if policy == run.hybrid[key]["policy"] else None
            if threshold is None:
                threshold = run.policy_thresholds[key][policy]
            sensitivity.append({"seed": run.seed, "policy": policy, "selected_on_validation": int(policy == run.hybrid[key]["policy"]),
                                "threshold": threshold, **evaluate(y, s >= threshold)})
        for other in ("rules_context", "ml_context", "ml_payload"):
            tests.append({"seed": run.seed, "first": other, "second": "hybrid_context",
                          **mcnemar(y, predictions[other], predictions["hybrid_context"]),
                          **family_bootstrap_f1_difference(y, predictions[other], predictions["hybrid_context"], table.origin[test], run.seed)})
        for endpoint in sorted(set(table.endpoint)):
            m = table.endpoint[test] == endpoint
            for detector, predicted in predictions.items():
                kind, config = detector.split("_")
                rows.append({"seed": run.seed, "detector": kind, "features": config, "endpoint": endpoint,
                             "model": run.best[config] if kind != "rules" else "", **evaluate(y[m], predicted[m])})
    overall = [r for r in rows if "endpoint" not in r]
    write_csv("exp05_hybrid_comparison", overall)
    write_csv("exp05_hybrid_comparison_summary", summarise(overall, ["detector", "features"]))
    write_csv("exp05_per_endpoint_summary", summarise([r for r in rows if "endpoint" in r], ["endpoint", "detector", "features"]))
    write_csv("exp05_significance", tests)
    write_csv("exp05_policy_sensitivity", sensitivity)
    write_csv("exp05_policy_sensitivity_summary", summarise(sensitivity, ["policy"]))


# ------------------------------------------------------------ experiments 6 and 7
def augmented_training(run: SeedRun):
    """Training partition plus TRAINING-purpose variants of it."""
    table, train = run.table, run.masks["train"]
    attacks = variants_of(table, train, V.TRAINING, run.seed, only_attacks=True, limit=700)
    benign_mask = train & (table.y == 0)
    benign = variants_of(table, benign_mask, (V.to_form,), run.seed, only_attacks=False, limit=300)
    filter_benign = variants_of(table, benign_mask & (table.endpoint == "filter"), (V.wrap_or,), run.seed, only_attacks=False, limit=150)
    parts = [t for t in (attacks, benign, filter_benign) if t is not None]
    return parts


def refit(run: SeedRun, config: str, held_out: str | None, augment: bool):
    """Fit the selected model with an attack type removed and/or augmentation added."""
    import pandas as pd

    table = run.table
    name = run.best[config]
    keep = run.masks["train"] & ~((table.y == 1) & (table.attack_type == held_out))
    frames, labels = [table.matrix(config, keep)], [table.y[keep]]
    if augment:
        subset = {**run.masks, "train": keep}
        shadow = type("Shadow", (), {"table": table, "masks": subset, "seed": run.seed})()
        for part in augmented_training(shadow):
            frames.append(part.matrix(config))
            labels.append(part.y)
    X, y = pd.concat(frames, ignore_index=True), np.concatenate(labels)
    return M.fit_fixed(name, run.params[(config, name)], X, y, run.seed)


def predict_with(run: SeedRun, model, table: Table, config: str, mask, hybrid: bool):
    key = (config, run.best[config])
    p = M.probabilities(model, table.matrix(config, mask))
    if not hybrid:
        return (p >= run.threshold[key]).astype(int)
    index = np.arange(len(table)) if mask is None else np.flatnonzero(mask)
    policy = run.hybrid[key]
    s = np.array([score(table.rules[config][i], q, policy["policy"]) for i, q in zip(index, p)])
    return (s >= policy["threshold"]).astype(int)


def evaluation_sets(run: SeedRun) -> dict:
    """Test attacks rewritten by each transform, keyed by transform name."""
    sets = {}
    for transform in V.VALIDATION + V.EVALUATION:
        made = variants_of(run.table, run.masks["test"], (transform,), run.seed, limit=300)
        if made is not None:
            purpose = "validation_type" if transform in V.VALIDATION else "evaluation_only"
            sets[(purpose, transform.__name__)] = made
    return sets


def robustness(augment: bool):
    held_rows, variant_rows = [], []
    for run in runs():
        table, test = run.table, run.masks["test"]
        models = {c: refit(run, c, None, augment) if augment else run.models[(c, run.best[c])] for c in CONFIGS}
        y = table.y[test]
        tag = "augmented" if augment else "original"

        for (purpose, name), made in evaluation_sets(run).items():
            for config in CONFIGS:
                for hybrid in (False, True):
                    predicted = predict_with(run, models[config], made, config, None, hybrid)
                    variant_rows.append({"seed": run.seed, "training": tag, "purpose": purpose, "transform": name,
                                         "detector": "hybrid" if hybrid else "ml", "features": config,
                                         "attacks": len(made), "recall": float(predicted.mean())})
                if not augment:
                    variant_rows.append({"seed": run.seed, "training": "none", "purpose": purpose, "transform": name,
                                         "detector": "rules", "features": config, "attacks": len(made),
                                         "recall": float(made.rule_labels(config).mean())})
        for config in CONFIGS:
            for hybrid in (False, True):
                base = predict_with(run, models[config], table, config, test, hybrid)
                variant_rows.append({"seed": run.seed, "training": tag, "purpose": "clean", "transform": "none",
                                     "detector": "hybrid" if hybrid else "ml", "features": config,
                                     "attacks": int((y == 1).sum()), "recall": evaluate(y, base)["recall"],
                                     "fpr": evaluate(y, base)["fpr"], "f1": evaluate(y, base)["f1"]})

        for held_out in sorted(set(table.attack_type[table.y == 1])):
            held = (table.y == 1) & (table.attack_type == held_out)
            for config in CONFIGS:
                model = refit(run, config, held_out, augment)
                for hybrid in (False, True):
                    unseen = predict_with(run, model, table, config, held, hybrid)
                    seen_mask = held & test
                    seen = predict_with(run, models[config], table, config, seen_mask, hybrid) if seen_mask.any() else None
                    benign = predict_with(run, model, table, config, test & (table.y == 0), hybrid)
                    held_rows.append({"seed": run.seed, "training": tag, "held_out_type": held_out,
                                      "detector": "hybrid" if hybrid else "ml", "features": config,
                                      "held_out_attacks": int(held.sum()), "recall_unseen": float(unseen.mean()),
                                      "recall_when_seen": float(seen.mean()) if seen is not None else None,
                                      "benign_fpr": float(benign.mean())})
                if not augment:
                    held_rows.append({"seed": run.seed, "training": "none", "held_out_type": held_out,
                                      "detector": "rules", "features": config, "held_out_attacks": int(held.sum()),
                                      "recall_unseen": float(table.rule_labels(config)[held].mean()),
                                      "benign_fpr": float(table.rule_labels(config)[test & (table.y == 0)].mean())})
    return held_rows, variant_rows


def experiment_06():
    held, variant = robustness(augment=False)
    write_csv("exp06_held_out_operator_types", held)
    write_csv("exp06_held_out_operator_types_summary",
              summarise(held, ["held_out_type", "detector", "features"], ("recall_unseen", "recall_when_seen", "benign_fpr")))
    write_csv("exp06_unseen_transforms", variant)
    write_csv("exp06_unseen_transforms_summary",
              summarise(variant, ["purpose", "transform", "detector", "features"], ("recall", "fpr", "f1")))
    # Representation changes applied to benign test requests: do they raise alarms?
    rows = []
    for run in runs():
        # deep_nesting is excluded: it adds $nor, which the endpoint contract forbids,
        # so the rewritten request would no longer be benign.
        for transform in (V.reorder_pad, V.unicode_escape, V.double_url_encoding):
            made = variants_of(run.table, run.masks["test"] & (run.table.y == 0), (transform,), run.seed, only_attacks=False, limit=300)
            if made is None:
                continue
            for config in CONFIGS:
                for detector, predicted in (("ml", run.ml(made, config)[0]), ("hybrid", run.hybrid_predict(made, config)[0]),
                                            ("rules", made.rule_labels(config))):
                    rows.append({"seed": run.seed, "transform": transform.__name__, "detector": detector,
                                 "features": config, "requests": len(made), "fpr": float(predicted.mean())})
    write_csv("exp06_benign_under_transforms", rows)
    write_csv("exp06_benign_under_transforms_summary", summarise(rows, ["transform", "detector", "features"], ("fpr",)))


def experiment_07():
    held, variant = [], []
    for augment in (False, True):
        h, v = robustness(augment)
        held += [r for r in h if r["detector"] != "rules"]
        variant += [r for r in v if r["detector"] != "rules"]
    write_csv("exp07_augmentation_held_out", held)
    write_csv("exp07_augmentation_held_out_summary",
              summarise(held, ["training", "detector", "features"], ("recall_unseen", "benign_fpr")))
    write_csv("exp07_augmentation_transforms", variant)
    write_csv("exp07_augmentation_transforms_summary",
              summarise(variant, ["training", "purpose", "detector", "features"], ("recall", "fpr", "f1")))


# ------------------------------------------------------------ experiment 10
def experiment_10():
    groups = {
        "structure_only": ("structure",),
        "operator_only": ("operator",),
        "structure_operator (payload)": ("structure", "operator"),
        "payload+endpoint": ("structure", "operator", "endpoint"),
        "payload+endpoint+paramtype": ("structure", "operator", "endpoint", "paramtype"),
        "full_context": ("structure", "operator", "endpoint", "paramtype", "placement"),
        "full_minus_structure": ("operator", "endpoint", "paramtype", "placement"),
        "full_minus_operator": ("structure", "endpoint", "paramtype", "placement"),
        "full_minus_endpoint": ("structure", "operator", "paramtype", "placement"),
        "full_minus_paramtype": ("structure", "operator", "endpoint", "placement"),
        "endpoint_only (leakage check)": ("endpoint",),
        "context_only": ("endpoint", "paramtype", "placement"),
    }
    rows = []
    for run in runs():
        table, train, validation, test = run.table, run.masks["train"], run.masks["validation"], run.masks["test"]
        name = run.best["context"]
        extra = variants_of(table, validation, V.VALIDATION, run.seed, limit=200)  # as in SeedRun
        for label, prefixes in groups.items():
            columns = [c for c in FEATURES["context"] if c.split(".", 1)[0] in prefixes]
            model = M.fit_fixed(name, run.params[("context", name)], table.matrix(columns, train), table.y[train], run.seed)
            y_val, p_val = table.y[validation], M.probabilities(model, table.matrix(columns, validation))
            if extra is not None:
                y_val = np.r_[y_val, extra.y]
                p_val = np.r_[p_val, M.probabilities(model, extra.matrix(columns))]
            threshold, _ = best_threshold(y_val, p_val)
            p = M.probabilities(model, table.matrix(columns, test))
            rows.append({"seed": run.seed, "features": label, "n_features": len(columns), "model": name,
                         **evaluate(table.y[test], p >= threshold, p)})
    write_csv("exp10_feature_ablation", rows)
    write_csv("exp10_feature_ablation_summary", summarise(rows, ["features"]))

    from src.detection.rules.engine import load_rules

    rule_rows = []
    context_rules = load_rules()["context_rules"]
    for run in runs():
        table, test = run.table, run.masks["test"]
        key = ("context", run.best["context"])
        p = M.probabilities(run.models[key], table.matrix("context", test))
        index = np.flatnonzero(test)
        for removed in [None] + [r["id"] for r in context_rules]:
            verdicts = []
            for i in index:
                kept = [r for r in table.rules["context"][i]["rules"] if r["id"] != removed]
                verdicts.append({"label": int(any(r["action"] == "block" for r in kept)), "rules": kept})
            rules = np.array([v["label"] for v in verdicts])
            policy = run.hybrid[key]
            hybrid = np.array([score(v, q, policy["policy"]) >= policy["threshold"] for v, q in zip(verdicts, p)])
            for detector, predicted in (("rules", rules), ("hybrid", hybrid)):
                rule_rows.append({"seed": run.seed, "removed_rule": removed or "none", "detector": detector,
                                  **evaluate(table.y[test], predicted)})
    write_csv("exp10_rule_ablation", rule_rows)
    write_csv("exp10_rule_ablation_summary", summarise(rule_rows, ["removed_rule", "detector"]))


# ------------------------------------------------------------ deployable model
def save_models():
    """Persist the first seed's models for the middleware, plus latency of each."""
    run = runs()[0]
    table, test = run.table, run.masks["test"]
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    latency = []
    sample = np.flatnonzero(test)[:200]
    for config in CONFIGS:
        for name in M.MODEL_NAMES:
            model = run.models[(config, name)]
            single = [table.matrix(config).iloc[[i]] for i in sample]
            M.probabilities(model, single[0])
            times = []
            for frame in single:
                start = time.perf_counter()
                M.probabilities(model, frame)
                times.append((time.perf_counter() - start) * 1000)
            latency.append({"features": config, "model": name, "median_ms": float(np.median(times)),
                            "p95_ms": float(np.percentile(times, 95))})
        name = run.best[config]
        key = (config, name)
        joblib.dump(
            {"model": run.models[key], "model_name": name, "feature_names": FEATURES[config], "config": config,
             "threshold": run.threshold[key], "hybrid": run.hybrid[key], "seed": run.seed,
             "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "train_requests": int(run.masks["train"].sum()),
             "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__, "xgboost": xgboost.__version__}},
            MODEL_DIR / f"detector_{config}.joblib",
        )
    write_csv("exp05_model_inference_latency", latency)
    # Requests the deployed models never saw, for the middleware benchmark.
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    with open(PROCESSED_DIR / "deployed_test_requests.jsonl", "w", encoding="utf-8") as handle:
        for index in np.flatnonzero(test):
            handle.write(json.dumps(table.requests[index], ensure_ascii=False) + "\n")


EXPERIMENTS = {1: experiment_01, 2: experiment_02, 3: experiment_03, 4: experiment_04,
               5: experiment_05, 6: experiment_06, 7: experiment_07, 10: experiment_10}


def main(arguments):
    warnings.filterwarnings("ignore", category=UserWarning)
    chosen = [int(a) for a in arguments] or sorted(EXPERIMENTS)
    for number in chosen:
        start = time.time()
        print(f"experiment {number:02d} ...", flush=True)
        EXPERIMENTS[number]()
        print(f"experiment {number:02d} done in {time.time() - start:.1f}s", flush=True)
    if any(n in chosen for n in (3, 5)):
        save_models()
        print("models saved")
    write_json("run_configuration", {**CONFIG, "python": platform.python_version(), "platform": platform.platform(),
                                     "scikit-learn": sklearn.__version__, "xgboost": xgboost.__version__,
                                     "run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                     "experiments": chosen})


if __name__ == "__main__":
    main(sys.argv[1:])
