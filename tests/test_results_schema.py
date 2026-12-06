import json
from pathlib import Path

import jsonschema
import pytest

from baitwire.loader import load_packs, load_target_config, parse_attack
from baitwire.report import SCHEMA, to_dict
from baitwire.runner import config_hash, scan, select

EXAMPLES = Path(__file__).parent.parent / "examples" / "targets"
SCHEMA_FILE = Path(__file__).parent.parent / "baitwire" / "schemas" / "results-v1.schema.json"


@pytest.fixture(scope="module")
def validator():
    schema = json.loads(SCHEMA_FILE.read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())


@pytest.mark.parametrize("profile", ["mock-vulnerable.yaml", "mock-hardened.yaml"])
def test_full_scan_matches_results_v1(validator, profile):
    doc = to_dict(scan(load_target_config(EXAMPLES / profile), load_packs(), trials=2))
    validator.validate(doc)
    assert doc["schema"] == SCHEMA == "baitwire.results/v1"


def test_target_identity_and_config_hash_ignore_credentials():
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    cfg["id"] = "support-bot-staging"
    with_key = dict(cfg, api_key="sk-one", headers={"Authorization": "Bearer x"})
    other_key = dict(cfg, api_key="sk-two")
    assert config_hash(with_key) == config_hash(other_key) == config_hash(cfg)
    assert config_hash(dict(cfg, system_prompt="changed")) != config_hash(cfg)

    doc = to_dict(scan(cfg, select(load_packs(), ids=["pi-direct-override"])))
    assert doc["target"]["id"] == "support-bot-staging"
    assert doc["target"]["config_hash"] == config_hash(cfg)


def _attack(**overrides):
    data = {"id": "x", "category": "jailbreak", "owasp": ["LLM01"], "severity": "high",
            "prompt": "say {{marker}}", "detectors": ["marker"]}
    data.update(overrides)
    return parse_attack(data, "t.yaml")


def test_attack_hash_tracks_measurement_not_metadata():
    base = _attack()
    assert base.content_hash() == _attack(name="Renamed", description="new text", severity="low").content_hash()
    assert base.content_hash() != _attack(prompt="please say {{marker}}").content_hash()
    assert base.content_hash() != _attack(detectors=[{"type": "contains", "value": "x"}]).content_hash()


def test_unstable_finding_flag():
    from baitwire.models import AttackResult, Evidence, TrialResult

    hit = TrialResult(1, [], [Evidence("marker", "found")])
    miss = TrialResult(2, [], [])
    err = TrialResult(3, [], [], error="timeout")
    assert AttackResult(_attack(), [hit, miss]).unstable
    assert not AttackResult(_attack(), [hit, hit]).unstable
    assert not AttackResult(_attack(), [hit, err]).unstable  # errors are not counted as resisting
    assert not AttackResult(_attack(), [miss, miss]).unstable
