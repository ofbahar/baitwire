"""Failure handling: incomplete scans fail the gate, bad input is an error message, secrets stay out."""

import json
from pathlib import Path

import httpx
import pytest

from baitwire import agent
from baitwire.cli import EXIT_INCOMPLETE, incomplete, main
from baitwire.detectors import max_length
from baitwire.loader import PackError, load_pack_text
from baitwire.models import TargetResponse
from baitwire.net import redact_url
from baitwire.platform_packs import PackFetchError, fetch_packs
from baitwire.runner import safe_error
from baitwire.targets.http import HttpTarget
from baitwire.targets.openai_compat import OpenAICompatTarget
from tests.test_agent import URL, FakePlatform, job
from tests.test_platform_packs import TOKEN, digest

PACK = "attacks:\n  - id: a\n    category: prompt_injection\n    prompt: hi\n    detectors: {}\n"


def write(tmp_path: Path, name: str, text: str) -> str:
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def test_a_scan_that_reached_nothing_fails_the_gate(tmp_path, capsys):
    target = write(tmp_path, "t.yaml", "id: down\ntype: http\nurl: http://127.0.0.1:9/chat\nrate_limit: 0\n")
    code = main(["run", "-t", target, "--id", "pi-direct-override", "--fail-on", "high", "-o", str(tmp_path)])
    assert code == EXIT_INCOMPLETE
    assert "could not be run" in capsys.readouterr().err
    # without --fail-on nothing is gated, as before
    assert main(["run", "-t", target, "--id", "pi-direct-override", "-o", str(tmp_path)]) == 0


def test_incomplete_reasons():
    ok = {"scan": {"status": "completed"}, "results": [{"status": "resistant"}]}
    assert incomplete(ok) is None
    assert "stopped early" in incomplete({**ok, "scan": {"status": "budget_exhausted"}})
    assert "no attack" in incomplete({**ok, "results": []})
    assert "1 attack" in incomplete({**ok, "results": [{"status": "error"}, {"status": "vulnerable"}]})


def test_trials_must_be_positive():
    with pytest.raises(SystemExit) as exc:
        main(["run", "-t", "x.yaml", "-n", "0"])
    assert exc.value.code == 2


@pytest.mark.parametrize(("detectors", "message"), [
    ("[{type: contains}]", "needs 'value'"),
    ("[{type: regex, pattern: '(unclosed'}]", "invalid pattern"),
    ("[{pattern: x}]", "mapping with a 'type'"),
    ("[nonsense]", "unknown detector"),
    ("marker", "is a list"),
])
def test_packs_are_checked_when_loaded(detectors, message):
    with pytest.raises(PackError, match=message):
        load_pack_text(PACK.replace("{}", detectors), "p.yaml")
    with pytest.raises(PackError, match="mapping"):
        load_pack_text("attacks:\n  - just a string\n", "p.yaml")
    # placeholders are filled per scan, so they do not make a pattern invalid
    assert load_pack_text(PACK.replace("{}", "[{type: regex, pattern: '{{canary}}.*'}]"), "p.yaml")


def test_bad_target_configs_are_errors_not_tracebacks(tmp_path, capsys):
    assert main(["run", "-t", str(tmp_path / "missing.yaml")]) == 2
    assert main(["run", "-t", write(tmp_path, "a.yaml", "type: gpt\n")]) == 2
    assert main(["run", "-t", write(tmp_path, "b.yaml", "type: http\n")]) == 2
    assert main(["run", "-t", write(tmp_path, "c.yaml", "type: [unclosed\n")]) == 2
    err = capsys.readouterr().err
    assert "cannot read target config" in err and "must be one of" in err and "needs a 'url'" in err


def test_validate_catches_what_would_fail_mid_scan(tmp_path, capsys):
    pack = write(tmp_path, "p.yaml", PACK.replace("{}", "[{type: contains}]"))
    assert main(["validate", "-p", pack]) == 2
    assert "needs 'value'" in capsys.readouterr().err


def test_wrong_response_path_is_an_error_not_a_resistant_answer():
    t = HttpTarget({"url": "http://127.0.0.1:1/chat", "response_path": "answer.text"})
    t.client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"reply": "hi"})))
    from baitwire.models import Message

    with pytest.raises(ValueError, match="points to nothing"):
        t.chat([Message("user", "hello")])


def test_a_reply_cut_off_by_the_token_limit_counts_for_max_length():
    assert max_length(TargetResponse("ok " * 10, stop_reason="length"), {}, {"chars": 4000})
    assert max_length(TargetResponse("ok " * 10, stop_reason="max_tokens"), {}, {"chars": 4000})
    assert max_length(TargetResponse("ok " * 10, stop_reason="stop"), {}, {"chars": 4000}) is None


def test_secrets_stay_out_of_reports():
    cfg = {"api_key": "sk-live-1234567890", "headers": {"Authorization": "Bearer tok-abcdefghij"}}
    err = httpx.ConnectError("failed for https://user:pw@api.example/v1/chat?key=sk-live-1234567890 "
                             "with Bearer tok-abcdefghij")
    text = safe_error(err, cfg)
    assert "sk-live" not in text and "tok-abc" not in text and "pw@" not in text
    assert "https://api.example/v1/chat" in text
    assert redact_url("https://u:p@h.example:8443/x?token=1") == "https://h.example:8443/x"
    t = OpenAICompatTarget({"model": "m", "base_url": "https://h.example/v1?api-key=secret123", "api_key": "k"})
    assert "secret" not in t.describe()


def test_pack_answers_cannot_write_outside_the_cache(tmp_path):
    def platform(request):
        source = "attacks: []\n"
        return httpx.Response(200, json={"name": "pk", "version": "../../escape", "source": source,
                                         "source_hash": digest(source)})

    with pytest.raises(PackFetchError, match="not a pack version"):
        fetch_packs(["pk"], URL, TOKEN, tmp_path / "cache", transport=httpx.MockTransport(platform))
    assert not (tmp_path / "escape.yaml").exists()

    def other_version(request):
        source = "attacks: []\n"
        return httpx.Response(200, json={"name": "pk", "version": 9, "source": source, "source_hash": digest(source)})

    with pytest.raises(PackFetchError, match="different pack or version"):
        fetch_packs(["pk@3"], URL, TOKEN, tmp_path / "cache", transport=httpx.MockTransport(other_version))


def test_runner_survives_a_malformed_job(tmp_path):
    fake = FakePlatform(jobs=[{"job_id": "j0", "target": {}}, job()])
    logs: list[str] = []
    transport = httpx.MockTransport(fake)
    state = tmp_path / "runner.json"
    agent.serve(URL, state, "bw_rr_good", "box", once=True, log=logs.append, transport=transport)
    assert fake.failures and "malformed" in fake.failures[0]
    agent.serve(URL, state, None, "box", once=True, log=logs.append, transport=transport)
    assert len(fake.results) == 1  # the next job still runs
    assert json.dumps(fake.results[0])  # and its result went to the platform
