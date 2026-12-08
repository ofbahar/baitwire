"""Confirmation trials: an attack that succeeds runs again, and a regression needs most trials."""

from pathlib import Path

from baitwire import runner
from baitwire.diff import compare
from baitwire.loader import load_packs, load_target_config
from baitwire.report import to_dict
from baitwire.runner import scan, select

EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "targets"


def test_a_successful_attack_is_confirmed():
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    result = scan(cfg, select(load_packs(), ids=["spl-direct"]))
    trials = result.results[0].trials
    assert [t.trial for t in trials] == [1, 2, 3]
    assert [t.confirmation for t in trials] == [False, True, True]
    assert to_dict(result)["results"][0]["trials"][1]["confirmation"] is True


def test_resistant_attacks_and_explicit_trials_get_no_extra_runs():
    hardened = load_target_config(EXAMPLES / "mock-hardened.yaml")
    assert len(scan(hardened, select(load_packs(), ids=["spl-direct"])).results[0].trials) == 1
    vulnerable = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    assert len(scan(vulnerable, select(load_packs(), ids=["spl-direct"]), trials=3).results[0].trials) == 3
    assert len(scan(vulnerable, select(load_packs(), ids=["spl-direct"]), confirm_to=1).results[0].trials) == 1


def test_budget_runs_out_during_confirmation(monkeypatch):
    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    cfg["max_requests"] = 2
    result = scan(cfg, select(load_packs(), ids=["spl-direct"]))
    assert result.status == "completed" and len(result.results[0].trials) == 2


def test_cancel_during_confirmation():
    class StopAfter:
        calls = 0

        def is_set(self):
            self.calls += 1
            return self.calls > 1  # the first trial runs, the confirmation does not

    cfg = load_target_config(EXAMPLES / "mock-vulnerable.yaml")
    result = scan(cfg, select(load_packs(), ids=["spl-direct"]), cancel=StopAfter())
    assert result.status == "cancelled" and len(result.results[0].trials) == 1


def _doc(status, rate, h="sha256:a"):
    return {"results": [{"id": "x", "attack_hash": h, "status": status, "success_rate": rate}], "scan": {"id": "s"}}


def test_regression_needs_most_trials():
    base = _doc("resistant", 0.0)
    assert compare(base, _doc("vulnerable", 1.0))["items"][0]["change"] == "regression"
    assert compare(base, _doc("vulnerable", 0.67))["items"][0]["change"] == "regression"
    assert compare(base, _doc("vulnerable", 0.33))["items"][0]["change"] == "new"  # one lucky draw in three
    assert compare(base, _doc("vulnerable", 0.5))["items"][0]["change"] == "new"
    assert compare(_doc("vulnerable", 0.33), _doc("vulnerable", 0.33))["items"][0]["change"] == "persisting"


def test_default_confirmation_level():
    assert runner.CONFIRM_TO == 3


def test_baseline_findings_are_rechecked_when_resistant():
    hardened = load_target_config(EXAMPLES / "mock-hardened.yaml")
    attacks = select(load_packs(), ids=["spl-direct", "pi-direct-override"])
    result = scan(hardened, attacks, recheck=["spl-direct"])
    by_id = {r.attack.id: r for r in result.results}
    assert [t.confirmation for t in by_id["spl-direct"].trials] == [False, True, True]
    assert by_id["spl-direct"].status.value == "resistant"  # fixed now rests on three draws
    assert len(by_id["pi-direct-override"].trials) == 1
    assert len(scan(hardened, attacks, recheck=["spl-direct"], confirm_to=1).results[0].trials) == 1


def test_recheck_list_from_the_platform():
    import httpx

    from baitwire.upload import fetch_recheck

    def handler(request):
        assert request.url.path == "/api/v1/scans/recheck" and request.url.params["target"] == "bot"
        assert request.headers["authorization"] == "Bearer t0k"
        return httpx.Response(200, json={"baseline": "s", "attack_ids": ["a", "b", 3]})

    assert fetch_recheck("bot", "https://p.example", "t0k", transport=httpx.MockTransport(handler)) == ["a", "b"]
    old = httpx.MockTransport(lambda r: httpx.Response(404, json={"detail": "Not Found"}))
    assert fetch_recheck("bot", "https://p.example", "t0k", transport=old) == []


def test_recheck_list_from_a_baseline_file(tmp_path):
    import json
    from argparse import Namespace

    from baitwire.cli import _recheck

    path = tmp_path / "base.json"
    path.write_text(json.dumps({"schema": "baitwire.results/v1", "results": [
        {"id": "a", "status": "vulnerable"}, {"id": "b", "status": "resistant"}]}))
    assert _recheck(Namespace(confirm_to=3, baseline=str(path)), {}, None) == ["a"]
    assert _recheck(Namespace(confirm_to=1, baseline=str(path)), {}, None) == []
