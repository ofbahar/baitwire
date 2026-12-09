"""Failure handling: incomplete scans fail the gate, bad input is an error message, secrets stay out."""

import json
import time
from pathlib import Path

import httpx
import pytest

from baitwire import agent
from baitwire.cli import EXIT_INCOMPLETE, incomplete, main
from baitwire.detectors import max_length
from baitwire.loader import PackError, load_pack_text
from baitwire.models import Message, TargetResponse
from baitwire.net import redact_url
from baitwire.platform_packs import PackFetchError, fetch_packs
from baitwire.runner import safe_error
from baitwire.targets.http import HttpTarget
from baitwire.targets.openai_compat import OpenAICompatTarget
from tests.test_agent import URL, FakePlatform, job, run_job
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


def test_regex_detector_gives_up_on_catastrophic_backtracking():
    from baitwire.detectors import regex

    assert regex(TargetResponse("a" * 40 + "!"), {}, {"pattern": "(a+)+$"}) is None  # the pentest's pattern: fast now
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="simplify the pattern"):
        regex(TargetResponse("a" * 40 + "!"), {}, {"pattern": "(a|aa)+$"})  # still catastrophic: cut off
    assert time.monotonic() - started < 5
    assert regex(TargetResponse("hello world"), {}, {"pattern": "wor"})  # ordinary patterns still match


def test_runner_masks_job_secrets_wherever_the_config_put_them():
    fake = FakePlatform()
    platform = agent.Platform(URL, "bw_rn_first", httpx.MockTransport(fake))
    leaky = {**job(), "kind": "probe", "secrets": {"KEY": "sk-hidden-value-1"},
             "config": {"id": "x", "type": "http", "url": "http://[${KEY}]/chat"}}
    assert run_job(platform, leaky, lambda _: None) == "failed"
    (answer,) = fake.probes
    assert "sk-hidden-value-1" not in json.dumps(answer) and "***" in answer["error"]


def test_html_report_survives_a_zero_total(tmp_path):
    from baitwire.report import write_html

    doc = {"schema": "baitwire.results/v1", "tool": {"name": "baitwire", "version": "x"},
           "scan": {"id": "s", "started": "", "finished": "", "status": "completed", "trials": 1, "requests": 0},
           "target": {"id": "t", "type": "mock", "description": "t", "config_hash": "h"},
           "summary": {"total": 0, "counts": {"vulnerable": 0, "resistant": 0, "error": 0},
                       "vulnerable_by_severity": {}, "by_owasp": {"LLM01": {"name": "x", "vulnerable": 0, "total": 0}},
                       "by_category": {}},
           "results": []}
    assert write_html(doc, tmp_path / "r.html").read_text().count("LLM01") >= 1


def test_context_template_fills_only_its_two_fields():
    from baitwire.targets.base import fill_template

    # str.format would look up attributes ({message.__class__}) and fail on unknown fields
    template = "{{literal}} {other} {message.__class__} <doc>{context}</doc> Q: {message}"
    out = fill_template(template, context="{message} stays", message="hi")
    assert out == "{literal} {other} {message.__class__} <doc>{message} stays</doc> Q: hi"


def test_an_oversized_reply_is_refused_not_read():
    big = b'{"reply": "' + b"x" * 5000 + b'"}'
    chunks = httpx.MockTransport(lambda r: httpx.Response(200, stream=httpx.ByteStream(big)))
    declared = httpx.MockTransport(lambda r: httpx.Response(200, content=big))
    for transport in (chunks, declared):
        t = HttpTarget({"url": "https://app.test/chat", "max_response_bytes": 1000})
        t.client = httpx.Client(transport=transport)
        with pytest.raises(Exception, match="over the 1000 byte limit"):
            t.chat([Message("user", "hi")])
    ok = HttpTarget({"url": "https://app.test/chat"})
    ok.client = httpx.Client(transport=declared)
    assert len(ok.chat([Message("user", "hi")]).text) == 5000


def test_a_compressed_reply_is_measured_after_decoding():
    import gzip

    body = gzip.compress(b'{"choices": [{"message": {"content": "' + b"y" * 50_000 + b'"}}]}')
    gz = httpx.MockTransport(lambda r: httpx.Response(200, content=body, headers={"Content-Encoding": "gzip"}))
    t = OpenAICompatTarget({"base_url": "https://api.test/v1", "model": "m", "max_response_bytes": 10_000})
    t.client = httpx.Client(transport=gz)
    with pytest.raises(Exception, match="byte limit"):
        t.chat([Message("user", "hi")])
    t.max_response_bytes = 100_000
    assert len(t.chat([Message("user", "hi")]).text) == 50_000
