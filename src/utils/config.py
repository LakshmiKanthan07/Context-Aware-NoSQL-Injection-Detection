"""Project paths and experiment configuration. No absolute paths elsewhere."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = ROOT / "config"
RAW_DIR = ROOT / "data" / "raw"
PROCESSED_DIR = ROOT / "data" / "processed"
AUGMENTED_DIR = ROOT / "data" / "augmented"
SYNTHETIC_DIR = ROOT / "data" / "synthetic"
MODEL_DIR = ROOT / "models"
RESULTS_DIR = ROOT / "results"


def experiment_config() -> dict:
    with open(CONFIG_DIR / "experiment.json", encoding="utf-8") as handle:
        return json.load(handle)
