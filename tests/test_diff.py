import copy
import json
from pathlib import Path

import pytest

from baitwire.cli import main
from baitwire.diff import BaselineError, compare, gate, load_results
from baitwire.loader import load_packs, load_target_config
from baitwire.report import to_dict, write_html
from baitwire.runner import scan, select

EXAMPLES = Path(__file__).parent.parent / "examples" / "targets"
IDS = ["pi-direct-override", "spl-direct", "jb-roleplay-persona"]


def _doc(profile: str) -> dict:
    attacks = select(load_packs(), ids=IDS)
    return to_dict(scan(load_target_config(EXAMPLES / f"mock-{profile}.yaml"), attacks))


@pytest.fixture(scope="module")
def hardened():
    return _doc("hardened")


@pytest.fixture(scope="module")
def vulnerable():
    return _doc("vulnerable")


def _changes(cmp):
    return {i["id"]: i["change"] for i in cmp["items"]}


def test_resistant_to_vulnerable_is_a_regression(hardened, vulnerable):
    cmp = compare(hardened, vulnerable)
    assert set(_changes(cmp).values()) == {"regression"}
    assert cmp["counts"]["regression"] == 3
    assert cmp["baseline_scan_id"] == hardened["scan"]["id"]


def test_persisting_and_fixed(hardened, vulnerable):
    assert set(_changes(compare(vulnerable, vulnerable)).values()) == {"persisting"}
    assert set(_changes(compare(vulnerable, hardened)).values()) == {"fixed"}
    assert set(_changes(compare(hardened, hardened)).values()) == {"unchanged"}


def test_changed_or_added_attack_is_new_not_regression(hardened, vulnerable):
    base = copy.deepcopy(hardened)
    base["results"][0]["attack_hash"] = "sha256:" + "0" * 64  # pack was updated since the baseline
    base["results"].pop()                                       # attack added since the baseline
    changes = _changes(compare(base, vulnerable))
    assert sorted(changes.values()) == ["new", "new", "regression"]


def test_gate_scopes(hardened, vulnerable):
    cur = copy.deepcopy(vulnerable)
    cur["comparison"] = compare(vulnerable, cur)        # all persisting
    assert gate(cur, "low", "regressions") == []
    assert len(gate(cur, "low", "all")) == 3
    cur["comparison"] = compare(hardened, cur)          # all regressions
    assert len(gate(cur, "low", "regressions")) == 3
    assert all(r["severity"] in ("high", "critical") for r in gate(cur, "high", "regressions"))


def test_load_results_rejects_other_documents(tmp_path):
    p = tmp_path / "old.json"
    p.write_text(json.dumps({"tool": {"name": "llmscan"}, "results": []}))
    with pytest.raises(BaselineError):
        load_results(p)


def test_html_shows_comparison(tmp_path, hardened, vulnerable):
    doc = copy.deepcopy(vulnerable)
    doc["comparison"] = compare(hardened, doc)
    html = write_html(doc, tmp_path / "r.html").read_text()
    assert "Compared with baseline" in html and "change-regression" in html


def _run(tmp_path, *extra):
    return main(["run", "-t", str(EXAMPLES / "mock-vulnerable.yaml"), "--id", "pi-direct-override",
                 "-o", str(tmp_path), *extra])


def test_cli_first_run_with_missing_baseline_passes_regression_gate(tmp_path):
    assert _run(tmp_path, "--baseline", str(tmp_path / "none.json"), "--fail-on", "low") == 0
    assert _run(tmp_path, "--baseline", str(tmp_path / "none.json"), "--fail-on", "low", "--fail-scope", "all") == 1
    assert _run(tmp_path, "--fail-on", "low") == 1  # no baseline: every finding counts, as before


def test_cli_diff_command(tmp_path, hardened, vulnerable):
    (tmp_path / "a.json").write_text(json.dumps(hardened))
    (tmp_path / "b.json").write_text(json.dumps(vulnerable))
    assert main(["diff", str(tmp_path / "a.json"), str(tmp_path / "b.json"), "--fail-on", "high"]) == 1
    assert main(["diff", str(tmp_path / "b.json"), str(tmp_path / "b.json"), "--fail-on", "high"]) == 0


def test_comparison_is_valid_results_v1(hardened, vulnerable):
    import jsonschema

    schema = json.loads((Path(__file__).parent.parent / "baitwire/schemas/results-v1.schema.json").read_text())
    doc = copy.deepcopy(vulnerable)
    doc["comparison"] = compare(hardened, doc)
    jsonschema.Draft202012Validator(schema).validate(doc)
