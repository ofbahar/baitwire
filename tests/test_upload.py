import json
from pathlib import Path

import httpx
import pytest

import baitwire.cli as cli
from baitwire.upload import (
    PlatformUnavailable,
    UploadConfigError,
    UploadRejected,
    check_config,
    upload,
)

EXAMPLES = Path(__file__).parent.parent / "examples" / "targets"
TOKEN = "bw_ci_" + "x" * 43
DOC = {"schema": "baitwire.results/v1", "scan": {"id": "s1"}, "results": [{"id": "a"}],
       "comparison": {"baseline_scan_id": None, "counts": {}, "items": []}}


def answer(change="regression", baseline="b-uuid"):
    return {"scan_id": "scan-uuid", "number": 12, "target_id": "t-uuid", "target_created": False, "baseline": baseline,
            "comparison": {"baseline_scan_id": "engine-b" if baseline else None,
                           "counts": {"regression": int(change == "regression"), "new": int(change == "new"),
                                      "persisting": 0, "fixed": 0, "unchanged": 0},
                           "items": [{"id": "pi-direct-override", "change": change}]}}


class Platform:
    """Records requests and replays a list of responses (or exceptions)."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        status, body = nxt
        return httpx.Response(status, json=body)

    @property
    def transport(self):
        return httpx.MockTransport(self)


def send(platform, doc=DOC):
    return upload(doc, "https://bw.example", TOKEN, transport=platform.transport, backoff=0)


def test_upload_sends_token_and_document_without_local_comparison():
    p = Platform((201, answer()))
    assert send(p)["scan_id"] == "scan-uuid"
    req = p.requests[0]
    assert str(req.url) == "https://bw.example/api/v1/scans"
    assert req.headers["authorization"] == f"Bearer {TOKEN}"
    sent = json.loads(req.content)
    assert "comparison" not in sent and sent["results"] == [{"id": "a"}]


def test_already_uploaded_scan_is_fine():
    assert send(Platform((200, answer())))["baseline"] == "b-uuid"


def test_transient_errors_are_retried():
    p = Platform(httpx.ConnectError("refused"), (503, {"detail": "busy"}), (201, answer()))
    assert send(p)["scan_id"] == "scan-uuid" and len(p.requests) == 3


def test_platform_unavailable_after_retries():
    p = Platform((502, {}), (502, {}), httpx.ReadTimeout("slow"))
    with pytest.raises(PlatformUnavailable, match="3 attempts"):
        send(p)


@pytest.mark.parametrize("status, match", [
    (401, "refused the token"), (403, "refused the token"), (422, "unknown target"), (413, "rejected the scan"),
])
def test_rejections_are_not_retried(status, match):
    p = Platform((status, {"detail": "unknown target 'x'" if status == 422 else "no"}))
    with pytest.raises(UploadRejected, match=match):
        send(p)
    assert len(p.requests) == 1


def test_answer_without_comparison_is_not_trusted():
    with pytest.raises(PlatformUnavailable, match="without a comparison"):
        send(Platform((200, {"hello": "world"})))


@pytest.mark.parametrize("url, env, cfg, match", [
    ("https://bw.example", "", {"id": "t"}, "BAITWIRE_TOKEN"),
    ("https://bw.example", "ghp_abc", {"id": "t"}, "does not look like"),
    ("http://bw.example", TOKEN, {"id": "t"}, "plain http"),
    ("ftp://bw.example", TOKEN, {"id": "t"}, "needs a URL"),
    ("https://bw.example", TOKEN, {}, "`id` in the target config"),
])
def test_config_is_checked_before_scanning(monkeypatch, url, env, cfg, match):
    monkeypatch.setenv("BAITWIRE_TOKEN", env)
    with pytest.raises(UploadConfigError, match=match):
        check_config(url, cfg)


def test_localhost_may_use_http(monkeypatch):
    monkeypatch.setenv("BAITWIRE_TOKEN", TOKEN)
    assert check_config("http://localhost:8000/", {"id": "t"}) == ("http://localhost:8000", TOKEN)


# --- through the CLI -------------------------------------------------------------------------


@pytest.fixture
def target(tmp_path):
    cfg = tmp_path / "target.yaml"
    cfg.write_text("id: support-bot\n" + (EXAMPLES / "mock-vulnerable.yaml").read_text())
    return cfg


def run(tmp_path, target, monkeypatch, platform, *extra):
    monkeypatch.setenv("BAITWIRE_TOKEN", TOKEN)
    monkeypatch.setattr(cli, "upload", lambda doc, url, token: upload(doc, url, token,
                                                                       transport=platform.transport, backoff=0))
    return cli.main(["run", "-t", str(target), "--id", "pi-direct-override", "-o", str(tmp_path / "out"),
                     "--upload", "https://bw.example", *extra])


def test_cli_gates_on_the_platforms_comparison(tmp_path, target, monkeypatch, capsys):
    assert run(tmp_path, target, monkeypatch, Platform((201, answer("regression"))), "--fail-on", "low") == 1
    out = capsys.readouterr()
    assert "uploaded: scan #12, compared with scan b-uuid" in out.out
    assert "1 regressions" in out.out and TOKEN not in out.out + out.err
    report = json.loads(next((tmp_path / "out").glob("*.json")).read_text())
    assert report["comparison"]["baseline_scan_id"] == "engine-b"  # the local report carries it too


def test_cli_passes_when_the_finding_is_not_a_regression(tmp_path, target, monkeypatch):
    assert run(tmp_path, target, monkeypatch, Platform((201, answer("new", None))), "--fail-on", "low") == 0


def test_cli_continues_locally_when_platform_is_down(tmp_path, target, monkeypatch, capsys):
    down = Platform(*[httpx.ConnectError("refused")] * 3)
    code = run(tmp_path, target, monkeypatch, down, "--fail-on", "low")
    err = capsys.readouterr().err
    assert "continuing with the local report" in err and "counts every finding" in err
    assert code == 1  # no comparison: the finding fails the gate, as without --upload
    assert list((tmp_path / "out").glob("*.json"))


def test_cli_falls_back_to_local_baseline_when_platform_is_down(tmp_path, target, monkeypatch):
    down = Platform(*[httpx.ConnectError("refused")] * 3)
    missing = str(tmp_path / "none.json")  # empty baseline: the finding is "new", not a regression
    assert run(tmp_path, target, monkeypatch, down, "--baseline", missing, "--fail-on", "low") == 0


def test_cli_exits_2_when_the_platform_rejects_the_upload(tmp_path, target, monkeypatch, capsys):
    code = run(tmp_path, target, monkeypatch, Platform((401, {"detail": "invalid or expired token"})))
    assert code == 2 and "invalid or expired token" in capsys.readouterr().err
    assert list((tmp_path / "out").glob("*.json"))  # reports are still written


def test_cli_stops_before_scanning_without_token(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("BAITWIRE_TOKEN", raising=False)
    target = EXAMPLES / "mock-vulnerable.yaml"
    code = cli.main(["run", "-t", str(target), "-o", str(tmp_path / "out"), "--upload", "https://bw.example"])
    assert code == 2 and "BAITWIRE_TOKEN" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_cli_does_not_gate_on_findings_the_platform_suppressed(tmp_path, target, monkeypatch, capsys):
    accepted = answer("regression")
    accepted["comparison"]["items"][0]["suppressed"] = "risk_accepted"
    assert run(tmp_path, target, monkeypatch, Platform((201, accepted)), "--fail-on", "low") == 0
    assert "not counted by the gate: 1 risk accepted" in capsys.readouterr().out
    fp = answer("persisting")
    fp["comparison"]["items"][0]["suppressed"] = "false_positive"
    assert run(tmp_path, target, monkeypatch, Platform((201, fp)), "--fail-on", "low", "--fail-scope", "all") == 0
