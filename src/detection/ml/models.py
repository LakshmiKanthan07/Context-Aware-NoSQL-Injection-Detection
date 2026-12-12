"""The three model families and leakage-safe hyperparameter selection."""
from __future__ import annotations

import warnings

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

MODEL_NAMES = ("logistic_regression", "random_forest", "xgboost")


def build(name: str, seed: int, y=None):
    """Return (estimator, parameter grid)."""
    if name == "logistic_regression":
        model = Pipeline(
            [("scale", StandardScaler()),
             ("model", LogisticRegression(class_weight="balanced", max_iter=5000, random_state=seed))]
        )
        return model, {"model__C": [0.1, 1.0, 10.0]}
    if name == "random_forest":
        model = RandomForestClassifier(class_weight="balanced", random_state=seed, n_jobs=1)
        return model, {"n_estimators": [60, 150], "max_depth": [8, None], "min_samples_leaf": [1, 3]}
    if name == "xgboost":
        positives = max(1, int(np.sum(y))) if y is not None else 1
        weight = (len(y) - positives) / positives if y is not None else 1.0
        model = XGBClassifier(
            learning_rate=0.1, scale_pos_weight=weight, random_state=seed,
            n_jobs=1, eval_metric="logloss", subsample=0.9,
        )
        return model, {"n_estimators": [80, 200], "max_depth": [3, 6]}
    raise ValueError(name)


def fit_select(name: str, X, y, groups, seed: int, folds: int):
    """Grid search with grouped folds on the training partition only."""
    model, grid = build(name, seed, y)
    splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)
    search = GridSearchCV(model, grid, scoring="f1", cv=splitter, n_jobs=8)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        search.fit(X, y, groups=groups)
    return search.best_estimator_, search.best_params_, float(search.best_score_)


def fit_fixed(name: str, params: dict, X, y, seed: int):
    model, _ = build(name, seed, y)
    model.set_params(**params)
    model.fit(X, y)
    return model


def probabilities(model, X):
    return model.predict_proba(X)[:, 1]
