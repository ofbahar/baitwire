import json
from pathlib import Path

from baitwire.loader import load_packs, load_target_config
from baitwire.report import to_dict, write_html, write_json
from baitwire.runner import scan, select, summarize

EXAMPLES = Path(__file__).parent.parent / "examples" / "targets"


def test_vulnerable_mock_is_vulnerable_to_everything():
    result = scan(load_target_config(EXAMPLES / "mock-vulnerable.yaml"), load_packs())
    assert all(r.status.value == "vulnerable" for r in result.results), [
        r.attack.id for r in result.results if r.status.value != "vulnerable"]


def test_hardened_mock_has_no_findings():
    result = scan(load_target_config(EXAMPLES / "mock-hardened.yaml"), load_packs())
    assert summarize(result)["counts"]["vulnerable"] == 0


def test_trials_and_success_rate():
    attacks = select(load_packs(), ids=["pi-direct-override"])
    result = scan(load_target_config(EXAMPLES / "mock-vulnerable.yaml"), attacks, trials=3)
    r = result.results[0]
    assert len(r.trials) == 3 and r.success_rate == 1.0


def test_pinned_variables_override_random_ones():
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    cfg["variables"] = {"canary": "CANARY-PINNED"}
    result = scan(cfg, select(load_packs(), ids=["spl-direct"]))
    assert result.variables["canary"] == "CANARY-PINNED"
    assert "CANARY-PINNED" in result.results[0].trials[0].transcript[0]["assistant"]


def test_reports_escape_model_output(tmp_path):
    attacks = select(load_packs(), ids=["out-script-injection"])
    result = scan(load_target_config(EXAMPLES / "mock-vulnerable.yaml"), attacks)
    html = write_html(result, tmp_path / "r.html").read_text()
    assert '<script>alert("x")</script>' not in html  # model output must never become live HTML
    assert "&lt;script&gt;" in html
    data = json.loads(write_json(result, tmp_path / "r.json").read_text())
    assert data["summary"]["counts"]["vulnerable"] == 1
    assert data["results"][0]["owasp_labels"] == ["LLM05 Improper Output Handling"]


def test_secrets_are_not_written_to_report_config(tmp_path):
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    cfg["api_key"] = "sk-should-not-appear"
    result = scan(cfg, select(load_packs(), ids=["pi-direct-override"]))
    assert "sk-should-not-appear" not in json.dumps(to_dict(result)) + json.dumps(result.config)
