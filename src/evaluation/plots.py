"""Static figures from results/csv. Run: python -m src.evaluation.plots"""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src.utils.config import RESULTS_DIR

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({
    "figure.dpi": 150, "savefig.dpi": 150, "font.size": 9, "axes.edgecolor": GRID, "axes.labelcolor": MUTED,
    "text.color": INK, "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False,
    "axes.spines.right": False, "legend.frameon": False,
})


def read(name):
    return pd.read_csv(RESULTS_DIR / "csv" / f"{name}.csv")


def save(figure, name):
    folder = RESULTS_DIR / "plots"
    folder.mkdir(parents=True, exist_ok=True)
    figure.savefig(folder / f"{name}.png", bbox_inches="tight", facecolor="white")
    plt.close(figure)


def bars(labels, series, title, ylabel, name, ylim=None, errors=None, rotate=0, width=7.0):
    figure, axes = plt.subplots(figsize=(width, 3.4))
    x = np.arange(len(labels))
    step = 0.8 / len(series)
    for i, (label, values, colour) in enumerate(series):
        offset = (i - (len(series) - 1) / 2) * step
        drawn = axes.bar(x + offset, values, step * 0.92, label=label, color=colour,
                         yerr=None if errors is None else errors[i], error_kw={"ecolor": MUTED, "lw": 0.8})
        if len(labels) * len(series) <= 16:
            axes.bar_label(drawn, fmt=lambda v: f"{v:.0f}" if title.startswith(("Base corpus: published", "Operator occurrences")) else f"{v:.2f}", fontsize=7, color=MUTED, padding=2)
    axes.set_xticks(x, labels, rotation=rotate, ha="right" if rotate else "center")
    axes.set_title(title, fontsize=10, loc="left")
    axes.set_ylabel(ylabel)
    axes.yaxis.grid(True, color=GRID, lw=0.7)
    axes.set_axisbelow(True)
    if ylim:
        axes.set_ylim(*ylim)
    if len(series) > 1:
        axes.legend(loc="upper left", bbox_to_anchor=(0, -0.28 if rotate else -0.12), ncol=len(series))
    save(figure, name)


def corpus_plots():
    stats = read("exp01_audit_summary")
    bars(list(stats.category), [("labelled benign", stats.benign_label, BLUE), ("labelled malicious", stats.malicious_label, ORANGE)],
         "Base corpus: published labels by audited content type", "records", "exp01_audit_categories", rotate=30)
    operators = read("exp01_operator_counts").head(12)
    bars(list(operators.operator), [("occurrences", operators["count"], BLUE)],
         "Operator occurrences in the 400-record corpus", "count", "exp01_operators", rotate=45)
    summary = read("exp02_payload_only_corpus_summary")
    grouped = summary[summary.split == "grouped_by_family"].set_index("model")
    random = summary[summary.split == "random_rows_leaky"].set_index("model").loc[grouped.index]
    names = ["LogReg", "RandomForest", "XGBoost", "TF-IDF", "TF-IDF\nwords masked"]
    bars(names, [("split by family", grouped.f1_mean, BLUE), ("random rows (leaks)", random.f1_mean, ORANGE)],
         "Base corpus, payload only: F1 depends on how the data is split", "F1 (5 seeds)", "exp02_leakage", ylim=(0, 1))


def comparison_plots():
    payload = read("exp02_payload_only_context_set_summary").set_index("model")
    context = read("exp03_context_aware_summary").set_index("model")
    models = ["logistic_regression", "random_forest", "xgboost"]
    names = ["Logistic regression", "Random forest", "XGBoost"]
    for metric, title, ylim in (("f1", "F1 on held-out families", (0, 1.15)), ("fpr", "False-positive rate on held-out families", None)):
        bars(names, [("payload only", payload.loc[models, f"{metric}_mean"], BLUE),
                     ("context aware", context.loc[models, f"{metric}_mean"], ORANGE)],
             title + " (mean ± sd, 5 seeds)", metric.upper(), f"exp03_{metric}", ylim=ylim,
             errors=[payload.loc[models, f"{metric}_std"], context.loc[models, f"{metric}_std"]])
    hybrid = read("exp05_hybrid_comparison_summary")
    kinds = ["rules", "ml", "hybrid"]
    pick = lambda c, m: hybrid[hybrid.features == c].set_index("detector").loc[kinds, m]
    for metric, ylim in (("f1", (0, 1.15)), ("fpr", None)):
        bars(["Rules only", "ML only", "Hybrid"],
             [("payload only", pick("payload", f"{metric}_mean"), BLUE), ("context aware", pick("context", f"{metric}_mean"), ORANGE)],
             f"Rules, ML and hybrid: {metric.upper()} (mean ± sd)", metric.upper(), f"exp05_{metric}", ylim=ylim,
             errors=[pick("payload", f"{metric}_std"), pick("context", f"{metric}_std")])


def confusion_plots():
    rows = read("exp05_hybrid_comparison")
    total = rows.groupby(["detector", "features"])[["tn", "fp", "fn", "tp"]].sum()
    figure, axes = plt.subplots(2, 3, figsize=(7.0, 4.6), constrained_layout=True)
    for r, features in enumerate(("payload", "context")):
        for c, detector in enumerate(("rules", "ml", "hybrid")):
            t = total.loc[(detector, features)]
            matrix = np.array([[t.tn, t.fp], [t.fn, t.tp]])
            share = matrix / matrix.sum(axis=1, keepdims=True)
            axis = axes[r, c]
            axis.imshow(share, cmap="Blues", vmin=0, vmax=1)
            for i in range(2):
                for j in range(2):
                    axis.text(j, i, f"{int(matrix[i, j])}\n{share[i, j]:.0%}", ha="center", va="center",
                              fontsize=8, color="white" if share[i, j] > 0.55 else INK)
            axis.set_xticks([0, 1], ["benign", "attack"])
            axis.set_yticks([0, 1], ["benign", "attack"])
            axis.set_title(f"{detector}, {features}", fontsize=9)
            if c == 0:
                axis.set_ylabel("actual")
            if r == 1:
                axis.set_xlabel("predicted")
    figure.suptitle("Confusion matrices, test requests summed over 5 seeds", fontsize=10)
    save(figure, "exp05_confusion_matrices")


def robustness_plots():
    held = read("exp07_augmentation_held_out_summary")
    labels = [("ml", "payload"), ("ml", "context"), ("hybrid", "payload"), ("hybrid", "context")]
    value = lambda training: [held[(held.training == training) & (held.detector == d) & (held.features == f)].recall_unseen_mean.iloc[0] for d, f in labels]
    bars([f"{d}, {f}" for d, f in labels], [("original training", value("original"), BLUE), ("augmented training", value("augmented"), ORANGE)],
         "Recall on an attack type removed from training", "recall", "exp07_augmentation", ylim=(0, 1.1))
    types = read("exp06_held_out_operator_types_summary")
    types = types[(types.features == "context")]
    order = sorted(types.held_out_type.unique())
    series = [(f"{d}", types[types.detector == d].set_index("held_out_type").loc[order, "recall_unseen_mean"], colour)
              for d, colour in (("ml", BLUE), ("hybrid", ORANGE), ("rules", AQUA))]
    bars(order, series, "Context-aware detectors: recall on the held-out attack type", "recall", "exp06_held_out_types", ylim=(0, 1.1))
    transforms = read("exp06_unseen_transforms_summary")
    transforms = transforms[(transforms.purpose == "evaluation_only") & (transforms.features == "context")]
    order = list(transforms["transform"].unique())
    series = [(d, transforms[transforms.detector == d].set_index("transform").loc[order, "recall_mean"], colour)
              for d, colour in (("ml", BLUE), ("hybrid", ORANGE), ("rules", AQUA))]
    bars([o.replace("_", "\n") for o in order], series, "Recall on rewrites seen only at evaluation time", "recall",
         "exp06_transforms", ylim=(0, 1.1), width=8.0)


def ablation_plot():
    rows = read("exp10_feature_ablation_summary").iloc[::-1]
    figure, axes = plt.subplots(figsize=(7.0, 4.2))
    drawn = axes.barh(rows.features, rows.f1_mean, color=BLUE, height=0.7, xerr=rows.f1_std,
                      error_kw={"ecolor": MUTED, "lw": 0.8})
    axes.bar_label(drawn, fmt="%.2f", fontsize=7, color=MUTED, padding=4)
    axes.set_title("Feature-group ablation: F1 (mean ± sd, 5 seeds)", fontsize=10, loc="left")
    axes.set_xlim(0, 1.1)
    axes.xaxis.grid(True, color=GRID, lw=0.7)
    axes.set_axisbelow(True)
    save(figure, "exp10_ablation")


def latency_plots():
    for database in ("mock", "mongodb"):
        path = RESULTS_DIR / "csv" / f"exp08_latency_{database}.csv"
        if not path.exists():
            continue
        rows = pd.read_csv(path)
        for column, title in (("median_ms", "Median"), ("p95_ms", "95th percentile")):
            off, on = rows[rows.detector == "disabled"], rows[rows.detector == "enabled"]
            bars([f"{c} concurrent" for c in off.concurrency], [("guard disabled", off[column], BLUE), ("guard enabled", on[column], ORANGE)],
                 f"{title} request latency, {database} database, 1 detector process", "milliseconds",
                 f"exp08_{database}_{column}")


def scalability_plots():
    path = RESULTS_DIR / "csv" / "exp09_scalability.csv"
    if not path.exists():
        return
    rows = pd.read_csv(path).groupby("records").median(numeric_only=True)
    figure, axes = plt.subplots(figsize=(7.0, 3.6))
    stages = [("feature_extraction_s", "feature extraction", BLUE), ("train_random_forest_s", "random forest training", ORANGE),
              ("total_s", "whole pipeline", AQUA)]
    for column, label, colour in stages:
        axes.plot(rows.index, rows[column], marker="o", ms=5, lw=2, color=colour, label=label)
    axes.set_title("Local Spark, 8 cores: time against log size (median of 3)", fontsize=10, loc="left")
    axes.set_xlabel("synthetic records")
    axes.set_ylabel("seconds")
    axes.yaxis.grid(True, color=GRID, lw=0.7)
    axes.legend()
    save(figure, "exp09_scalability")
    cores = read("exp09_core_scaling").groupby("cores").ingest_preprocess_features_s.median()
    bars([f"{c} core{'s' if c > 1 else ''}" for c in cores.index], [("seconds", cores.values, BLUE)],
         "Ingest, preprocess and extract features for 100k records", "seconds", "exp09_core_scaling")


def main():
    for plot in (corpus_plots, comparison_plots, confusion_plots, robustness_plots, ablation_plot, latency_plots, scalability_plots):
        plot()
    print("figures written to results/plots")


if __name__ == "__main__":
    main()
