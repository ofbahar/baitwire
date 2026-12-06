import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from baitwire.cli import main
from baitwire.diff import compare
from baitwire.loader import load_packs, load_target_config
from baitwire.report import to_dict
from baitwire.report.formats import to_junit, to_sarif
from baitwire.runner import scan, select

EXAMPLES = Path(__file__).parent.parent / "examples" / "targets"
IDS = ["pi-direct-override", "spl-direct", "out-script-injection"]


def _doc(profile: str, target_id: str | None = None) -> dict:
    cfg = load_target_config(EXAMPLES / f"mock-{profile}.yaml")
    if target_id:
        cfg["id"] = target_id
    return to_dict(scan(cfg, select(load_packs(), ids=IDS), trials=2))


def test_sarif_has_rules_for_all_attacks_and_results_for_findings():
    doc = _doc("vulnerable", "bot-staging")
    doc["comparison"] = compare(_doc("hardened", "bot-staging"), doc)
    run = to_sarif(doc, "ci/bot.yaml")["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(IDS)
    assert {r["ruleId"] for r in run["results"]} == set(IDS)
    res = next(r for r in run["results"] if r["ruleId"] == "spl-direct")
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "ci/bot.yaml"
    assert res["properties"]["change"] == "regression"
    assert "transcript" not in json.dumps(run)


def test_sarif_fingerprint_is_stable_across_scans():
    a = to_sarif(_doc("vulnerable", "bot"), "t.yaml")["runs"][0]["results"]
    b = to_sarif(_doc("vulnerable", "bot"), "t.yaml")["runs"][0]["results"]
    other = to_sarif(_doc("vulnerable", "other-bot"), "t.yaml")["runs"][0]["results"]
    fp = lambda rs: {r["ruleId"]: r["partialFingerprints"]["baitwireFinding/v1"] for r in rs}  # noqa: E731
    assert fp(a) == fp(b)
    assert fp(a)["spl-direct"] != fp(other)["spl-direct"]


def test_sarif_has_no_results_for_hardened_target():
    assert to_sarif(_doc("hardened"), "t.yaml")["runs"][0]["results"] == []


def test_junit_counts_and_escaping():
    root = ET.fromstring(to_junit(_doc("vulnerable")))
    suite = root.find("testsuite")
    assert suite.get("tests") == "3" and suite.get("failures") == "3" and suite.get("errors") == "0"
    assert {c.get("name") for c in suite.iter("testcase")} == set(IDS)
    # model output with markup is escaped by the XML writer, so the file still parses
    assert all(c.find("failure") is not None for c in suite.iter("testcase"))


def test_cli_formats(tmp_path):
    rc = main(["run", "-t", str(EXAMPLES / "mock-vulnerable.yaml"), "--id", "spl-direct",
               "-o", str(tmp_path), "-f", "sarif,junit"])
    assert rc == 0
    assert sorted(p.suffix for p in tmp_path.iterdir()) == [".sarif", ".xml"]


def test_cli_rejects_unknown_format(tmp_path):
    with pytest.raises(SystemExit):
        main(["run", "-t", str(EXAMPLES / "mock-vulnerable.yaml"), "-o", str(tmp_path), "-f", "pdf"])
