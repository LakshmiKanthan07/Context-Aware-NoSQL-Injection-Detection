"""Parsing, context, features, rules, hybrid policy and metric definitions."""
import pytest

from src.detection.hybrid.policy import decide, score
from src.detection.rules.engine import evaluate_context, evaluate_payload
from src.evaluation.metrics import evaluate, mcnemar
from src.features.extract import FEATURE_GROUP_NAMES, context_features, feature_names, payload_features
from src.preprocessing.context import analyse, endpoint_for_path
from src.preprocessing.parsing import parse


def verdict(endpoint, raw):
    parsed = parse(raw)
    return evaluate_context(endpoint, parsed.value, raw, parsed.status, len(parsed.duplicate_keys))


def rule_ids(endpoint, raw):
    return {r["id"] for r in verdict(endpoint, raw)["rules"]}


# ------------------------------------------------------------------ parsing
@pytest.mark.parametrize("text,status,value", [
    ('{"a": 1}', "json", {"a": 1}),
    ("{user: 'a', n: 2,}", "relaxed", {"user": "a", "n": 2}),
    ('db.users.find({"age": {"$gt": 25}}).limit(1)', "shell", {"age": {"$gt": 25}}),
    ("username=admin&password[$ne]=x", "querystring", {"username": "admin", "password": {"$ne": "x"}}),
    ("login%255B%2524ne%255D%3D1%26pass%3D2", "querystring", {"login": {"$ne": "1"}, "pass": "2"}),
    ('{"p": {"\\u0024ne": 1}}', "json", {"p": {"$ne": 1}}),
])
def test_parse_forms(text, status, value):
    parsed = parse(text)
    assert (parsed.status, parsed.value) == (status, value)


def test_unparseable_and_empty():
    assert parse("' || 1==1").status == "unparsed"
    assert parse("").value == {}


def test_duplicate_keys_are_reported_not_dropped():
    parsed = parse('{"password": {"$ne": 1}, "password": "x"}')
    assert parsed.duplicate_keys == ["password"]
    assert len(parsed.value) == 2


def test_deeply_nested_input_does_not_crash():
    assert parse("[" * 5000 + "]" * 5000).status in {"unparsed", "json"}


def test_parser_never_evaluates_code():
    assert parse("db.dropDatabase(); __import__('os')").status == "unparsed"


# ------------------------------------------------------------------ context
def test_endpoint_lookup():
    assert endpoint_for_path("/api/login?x=1") == "login"
    assert endpoint_for_path("/nowhere") is None


def test_same_operator_depends_on_context():
    assert "R001" in rule_ids("login", '{"username": "a", "password": {"$ne": "x"}}')
    assert verdict("filter", '{"filter": {"status": {"$ne": "x"}}}')["label"] == 0
    assert verdict("search", '{"price": {"$gt": 10}}')["label"] == 0
    assert "R001" in rule_ids("profile", '{"age": {"$gt": 10}}')


def test_filter_contract():
    assert "R004" in rule_ids("filter", '{"filter": {"password": {"$ne": null}}}')
    assert "R004" in rule_ids("filter", '{"filter": {"$or": [{"isAdmin": true}]}}')
    assert "R003" in rule_ids("filter", '{"filter": {"$where": "sleep(1)"}}')
    assert "R002" in rule_ids("filter", '{"filter": {"price": {"$gt": ""}}}')
    assert "R007" in rule_ids("filter", '{"filter": {"name": {"$regex": "(a+)+$"}}}')


def test_type_mismatch_is_flagged_but_not_blocked():
    result = verdict("profile", '{"name": "A", "age": "22"}')
    assert result["label"] == 0 and "R005" in {r["id"] for r in result["rules"]}


def test_findings_name_the_field():
    findings = analyse("login", {"username": "a", "password": {"$ne": 1}})
    assert [(f.kind, f.path) for f in findings] == [("operator_where_primitive_expected", "password")]


# ------------------------------------------------------------------ features
def test_feature_groups_and_values():
    features = {**payload_features({"password": {"$ne": ""}}), **context_features("login", {"password": {"$ne": ""}})}
    assert features["operator.comparison"] == 1
    assert features["operator.empty_operand"] == 1
    assert features["endpoint.login"] == 1
    assert features["placement.operator_where_primitive_expected"] == 1
    assert set(feature_names(("structure",))) <= set(features)
    assert not [n for n in feature_names(("structure", "operator")) if n.startswith(("endpoint", "paramtype", "placement"))]
    assert FEATURE_GROUP_NAMES == ("structure", "operator", "endpoint", "paramtype", "placement")


def test_features_ignore_representation():
    compact = parse('{"a":{"$ne":1}}')
    spaced = parse('{ "a" : { "\\u0024ne" : 1 } }')
    assert payload_features(compact.value) == payload_features(spaced.value)


# ------------------------------------------------------------------ rules / hybrid
def test_payload_rules_cannot_see_context():
    assert evaluate_payload({"status": {"$ne": "x"}})["label"] == 1


def test_benign_text_mentioning_operators_is_allowed():
    assert verdict("search", '{"q": "how to use $ne in mongodb"}')["label"] == 0


def test_hybrid_policies():
    critical = verdict("filter", '{"filter": {"$where": "1"}}')
    clean = verdict("login", '{"username": "a", "password": "b"}')
    high = verdict("login", '{"username": "a", "password": {"$ne": 1}}')
    assert score(critical, 0.0, "critical_ml") == 1.0
    assert score(high, 0.45, "critical_ml") == pytest.approx(0.9)
    assert score(high, 0.0, "or") == 1.0
    assert decide(clean, 0.1, "or", 0.5)["label"] == 0
    assert decide(clean, 0.9, "or", 0.5)["label"] == 1
    assert decide(high, 0.2, "weighted", 0.5)["reasons"]


def test_privilege_field_on_write_endpoint_is_enforced():
    escalation = verdict("profile", '{"name": "Alice", "role": "admin"}')
    assert "R013" in [r["id"] for r in escalation["rules"]]
    assert escalation["label"] == 1
    for policy in ("or", "critical_ml", "weighted"):
        assert decide(escalation, 0.0, policy, 0.99)["label"] == 1
    # Unknown fields elsewhere stay a low-severity flag.
    search = verdict("search", '{"q": "shoes", "view": "grid"}')
    assert "R013" not in [r["id"] for r in search["rules"]] and search["label"] == 0
    assert verdict("profile", '{"name": "Alice", "age": 23}')["label"] == 0
    # Other undeclared fields on profile are flagged, not blocked.
    theme = verdict("profile", '{"name": "Alice", "theme": "dark"}')
    assert "R013" not in [r["id"] for r in theme["rules"]] and theme["label"] == 0
    nested = verdict("profile", '{"address": {"city": "Chennai", "isAdmin": true}}')
    assert "R013" in [r["id"] for r in nested["rules"]]


# ------------------------------------------------------------------ metrics
def test_metric_definitions():
    m = evaluate([1, 1, 1, 0, 0, 0], [1, 1, 0, 1, 0, 0])
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (2, 1, 2, 1)
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["f1"] == pytest.approx(2 / 3)
    assert m["fpr"] == pytest.approx(1 / 3)


def test_mcnemar_identical_predictions():
    assert mcnemar([1, 0], [1, 0], [1, 0])["p_value"] == 1.0
