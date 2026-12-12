"""Dataset integrity, leakage checks and the trained detector."""
import hashlib

import pytest

from src.data import variants as V
from src.data.corpus import audit_category, load_corpus
from src.data.traffic import generate
from src.evaluation.common import dataset_b, split, variants_of
from src.utils.config import MODEL_DIR, RAW_DIR, experiment_config

ZIP_MD5 = "33f899684c34be6d2b41889035f74a04"  # published by Zenodo for record 8256115


def test_raw_dataset_is_untouched():
    archive = RAW_DIR / "zenodo_8256115" / "No-SQL_Gen-v1.0.zip"
    assert hashlib.md5(archive.read_bytes()).hexdigest() == ZIP_MD5
    rows = load_corpus()
    assert len(rows) == 400
    assert sum(r["label"] for r in rows) == 221


def test_audit_categories():
    assert audit_category('db.users.find({"age": {"$gt": 1}})') == "operator_query"
    assert audit_category('{"$where": "1==1"}') == "javascript_injection"
    assert audit_category("' || 1==1") == "javascript_injection"
    assert audit_category('{"user": req.query.user}') == "server_code"
    assert audit_category("SELECT * FROM t") == "not_mongodb"


def test_generation_is_reproducible():
    first, second = generate()[0], generate()[0]
    assert [r["raw_body"] for r in first] == [r["raw_body"] for r in second]


def test_every_endpoint_has_the_same_attack_share():
    requests = generate()[0]
    shares = {}
    for r in requests:
        shares.setdefault(r["endpoint"], []).append(r["label"])
    assert len({round(sum(v) / len(v), 3) for v in shares.values()}) == 1


@pytest.mark.parametrize("seed", experiment_config()["seeds"])
def test_no_family_crosses_partitions(seed):
    table = dataset_b()
    masks = split(table, seed)
    groups = {name: set(table.origin[m]) for name, m in masks.items()}
    assert not groups["train"] & groups["test"]
    assert not groups["train"] & groups["validation"]
    assert not groups["validation"] & groups["test"]
    assert sum(m.sum() for m in masks.values()) == len(table)


def test_variants_stay_with_their_parent():
    table = dataset_b()
    masks = split(table, 11)
    made = variants_of(table, masks["test"], V.TRAINING + V.EVALUATION, 11, limit=50)
    assert set(made.origin) <= set(table.origin[masks["test"]])
    assert all("parent_id" in r and "variant" in r for r in made.requests)


def test_variant_pools_do_not_overlap():
    assert not set(V.TRAINING) & set(V.EVALUATION)
    assert not set(V.TRAINING) & set(V.VALIDATION)
    assert not set(V.VALIDATION) & set(V.EVALUATION)


# ------------------------------------------------------------------ detector
@pytest.fixture(scope="module")
def detector():
    if not (MODEL_DIR / "detector_context.joblib").exists():
        pytest.skip("train first: python -m src.evaluation.experiments")
    from src.detection.detector import Detector

    return Detector()


def ask(detector, path, body, **extra):
    return detector.analyse({"path": path, "raw_body": body, **extra}, compare=True)


def test_ml_prediction_shape(detector):
    result = ask(detector, "/api/login", '{"username": "a", "password": "b"}')
    assert 0.0 <= result["ml"]["probability"] <= 1.0
    assert result["timings"]["total_ms"] > 0
    assert set(result["payload_only"]) >= {"ml_probability", "rules_label", "hybrid_label"}


@pytest.mark.parametrize("path,body", [
    ("/api/login", '{"username": "alice", "password": "Alice@demo1"}'),
    ("/api/search", '{"q": "laptop", "price": {"$gt": 100}}'),
    ("/api/filter", '{"filter": {"status": {"$ne": "archived"}}}'),
    ("/api/profile", '{"name": "Alice", "age": 23}'),
])
def test_benign_requests_are_allowed(detector, path, body):
    assert ask(detector, path, body)["decision"]["label"] == 0


@pytest.mark.parametrize("path,body", [
    ("/api/login", '{"username": "admin", "password": {"$ne": ""}}'),
    ("/api/login", "username=admin&password[$gt]="),
    ("/api/filter", '{"filter": {"password": {"$ne": null}}}'),
    ("/api/filter", '{"filter": {"$where": "sleep(5000)"}}'),
    ("/api/login", '{"username": '),
])
def test_suspicious_requests_are_rejected_with_reasons(detector, path, body):
    decision = ask(detector, path, body)["decision"]
    assert decision["label"] == 1 and decision["reasons"]


def test_operator_in_url_query_is_seen(detector):
    result = ask(detector, "/api/login", '{"username": "a"}', query="password[$ne]=1")
    assert result["decision"]["label"] == 1
