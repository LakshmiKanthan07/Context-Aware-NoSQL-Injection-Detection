"""Metric definitions and significance tests.

positive class = malicious
precision = TP/(TP+FP)   recall = TP/(TP+FN)   F1 = 2PR/(P+R)
false-positive rate = FP/(FP+TN)
"""
from __future__ import annotations

import numpy as np
from scipy.stats import binomtest
from sklearn.metrics import average_precision_score, roc_auc_score


def _ratio(a, b):
    return float(a / b) if b else float("nan")


def evaluate(y, predicted, scores=None) -> dict:
    y, predicted = np.asarray(y), np.asarray(predicted)
    tp = int(((y == 1) & (predicted == 1)).sum())
    tn = int(((y == 0) & (predicted == 0)).sum())
    fp = int(((y == 0) & (predicted == 1)).sum())
    fn = int(((y == 1) & (predicted == 0)).sum())
    precision = _ratio(tp, tp + fp) if tp + fp else 0.0
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * tp, 2 * tp + fp + fn)
    out = {
        "n": int(len(y)), "accuracy": _ratio(tp + tn, len(y)), "precision": precision,
        "recall": recall, "f1": f1, "fpr": _ratio(fp, fp + tn),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
    }
    if scores is not None and len(set(y.tolist())) == 2:
        out["roc_auc"] = float(roc_auc_score(y, scores))
        out["pr_auc"] = float(average_precision_score(y, scores))
    return out


def mcnemar(y, first, second) -> dict:
    """Exact McNemar test on paired predictions."""
    y, first, second = map(np.asarray, (y, first, second))
    a = int(((first == y) & (second != y)).sum())
    b = int(((first != y) & (second == y)).sum())
    p = float(binomtest(a, a + b, 0.5).pvalue) if a + b else 1.0
    return {"only_first_correct": a, "only_second_correct": b, "p_value": p}


def family_bootstrap_f1_difference(y, first, second, groups, seed=0, rounds=1000) -> dict:
    """95 % CI of F1(second) - F1(first), resampling whole families.

    Requests from one family are correlated, so resampling single rows would
    understate the uncertainty.
    """
    y, first, second, groups = map(np.asarray, (y, first, second, groups))
    ids = np.unique(groups)
    counts = np.zeros((len(ids), 6))
    for row, group in enumerate(ids):
        m = groups == group
        for col, predicted in ((0, first), (3, second)):
            counts[row, col] = ((y[m] == 1) & (predicted[m] == 1)).sum()
            counts[row, col + 1] = ((y[m] == 0) & (predicted[m] == 1)).sum()
            counts[row, col + 2] = ((y[m] == 1) & (predicted[m] == 0)).sum()
    rng = np.random.default_rng(seed)
    draws = rng.integers(0, len(ids), size=(rounds, len(ids)))
    totals = counts[draws].sum(axis=1)

    def f1(t, col):
        denominator = 2 * t[:, col] + t[:, col + 1] + t[:, col + 2]
        return np.divide(2 * t[:, col], denominator, out=np.zeros(len(t)), where=denominator > 0)

    difference = f1(totals, 3) - f1(totals, 0)
    low, high = np.percentile(difference, [2.5, 97.5])
    return {"ci_low": float(low), "ci_high": float(high)}
