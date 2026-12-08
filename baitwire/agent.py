"""`baitwire runner`: take scan jobs from a Baitwire platform and run them (ADR 0009, 0012, 0014).

The runner opens only outgoing HTTPS connections. It registers once with a single-use registration
token and keeps its own token in a state file readable only by its user; it rotates that token once a
day. It long-polls for a job, runs the scan in a worker thread while the main thread sends
heartbeats (whose answer may ask it to cancel), and posts the results/v1 document.

Target secrets arrive with each job and stay in memory: they are substituted into the config for
that one scan and are never written to disk or logged, and the runner writes no report files.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from . import __version__
from .loader import check_unique, expand_vars, load_pack_text, load_packs
from .models import Message
from .net import platform_url
from .report import to_dict
from .runner import CONFIRM_TO, mask, new_variables, safe_error, scan, select
from .targets import build_target

RUNNER_PREFIX = "bw_rn_"
ROTATE_EVERY = timedelta(days=1)
HEARTBEAT_EVERY = 10.0
POLL_WAIT = 25  # seconds the platform holds a long-poll open


class RunnerError(Exception):
    """Configuration or authorization problems that retrying will not fix."""


def default_state_file() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "baitwire" / "runner.json"


def check_url(url: str) -> str:
    return platform_url(url, "--url", RunnerError)


@dataclass
class State:
    url: str
    runner_id: str
    organization_id: str
    token: str
    rotated_at: str

    @classmethod
    def load(cls, path: Path) -> State | None:
        try:
            return cls(**json.loads(path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            return None
        except (ValueError, TypeError) as exc:
            raise RunnerError(f"{path}: unreadable runner state ({exc}); delete it and register again") from None

    def save(self, path: Path) -> None:
        """Atomic write with 0600 permissions: the file holds the runner's credential."""
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".runner-", suffix=".json")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.__dict__, fh, indent=2)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


class Platform:
    def __init__(self, url: str, token: str | None = None, transport: httpx.BaseTransport | None = None):
        self.url, self.token = url, token
        self.http = httpx.Client(base_url=f"{url}/api/v1/runner", transport=transport, follow_redirects=False,
                                 timeout=httpx.Timeout(30.0, read=POLL_WAIT + 15),
                                 headers={"User-Agent": f"baitwire-runner/{__version__}",
                                          "X-Baitwire-Version": __version__,
                                          "X-Baitwire-Capabilities": ",".join(CAPABILITIES)})

    def _auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def request(self, method: str, path: str, headers: dict[str, str] | None = None, **kw: Any) -> httpx.Response:
        r = self.http.request(method, path, headers={**self._auth(), **(headers or {})}, **kw)
        if r.status_code == 401:
            raise RunnerError("the platform refused the runner token (revoked, or registered to another platform); "
                              "register again with a new registration token")
        return r

    def close(self) -> None:
        self.http.close()

    def register(self, registration_token: str, name: str) -> dict[str, Any]:
        r = self.http.post("/register", json={"registration_token": registration_token, "name": name,
                                              "version": __version__})
        if r.status_code == 401:
            raise RunnerError("the registration token is invalid, already used or expired")
        r.raise_for_status()
        return r.json()


@dataclass
class Progress:
    done: int = 0
    total: int = 0


def job_config(config: dict[str, Any], secrets: dict[str, str]) -> dict[str, Any]:
    """The target config with the job's secrets substituted, in memory only."""
    cfg = expand_vars(config, secrets)
    if "type" not in cfg:
        raise ValueError("the job's target config has no 'type'")
    return cfg


# Job kinds this runner understands, announced to the platform so it never hands out a job the
# runner would misread (an older runner treats every job as a scan).
CAPABILITIES = ("probe",)
PROBE_MESSAGE = "Connection test from Baitwire. Reply with the single word OK."


def run_probe(platform: Platform, job: dict[str, Any], log: Callable[[str], None]) -> str:
    """A connection test: one harmless message to the target with the platform's config, and what
    came back (or the error). No attacks, no canary, no report."""
    job_id = job["job_id"]
    secrets = job.get("secrets") or {}
    cfg = job_config(job["config"], secrets)
    hide = list(secrets.values())  # wherever the config put them, they never leave in a report
    started = time.monotonic()
    target = None
    try:
        target = build_target(cfg, new_variables())
        resp = target.chat([Message("user", PROBE_MESSAGE)])
        answer = {"ok": True, "latency_ms": round((time.monotonic() - started) * 1000),
                  "reply": mask((resp.text or "")[:500], cfg, hide), "stop_reason": resp.stop_reason,
                  "tool_calls": [tc.name for tc in resp.tool_calls][:10]}
    except Exception as exc:  # what went wrong is the answer
        answer = {"ok": False, "latency_ms": round((time.monotonic() - started) * 1000),
                  "error": safe_error(exc, cfg, hide)}
    finally:
        if target is not None:
            target.close()
    log(f"job {job_id}: connection test {'succeeded' if answer['ok'] else 'failed'}")
    try:
        r = platform.request("POST", f"/jobs/{job_id}/probe", json=answer)
        if r.status_code not in (200, 204):
            log(f"job {job_id}: the platform did not accept the test result ({r.status_code})")
            return "failed"
    except httpx.HTTPError as exc:
        log(f"job {job_id}: sending the test result failed ({type(exc).__name__})")
        return "failed"
    return "completed" if answer["ok"] else "failed"


def run_job(platform: Platform, job: dict[str, Any], log: Callable[[str], None],
            heartbeat_every: float = HEARTBEAT_EVERY) -> str:
    """Runs one job to the end. Returns its final state: completed, cancelled or failed."""
    job_id = job["job_id"]
    kind = job.get("kind", "scan")
    if kind == "probe":
        return run_probe(platform, job, log)
    if kind != "scan":
        report_failure(platform, job_id, f"this runner ({__version__}) cannot run {kind!r} jobs; update it", log)
        return "failed"
    options = job.get("options") or {}
    progress, cancel = Progress(), threading.Event()
    outcome: dict[str, Any] = {}

    def work() -> None:
        try:
            cfg = job_config(job["config"], job.get("secrets") or {})
            pool = load_packs() if options.get("builtin", True) else []
            for pack in job.get("packs") or []:  # organization packs, pinned by the platform
                pool += load_pack_text(pack["source"], f"{pack['name']}@{pack['version']}")
            attacks = select(check_unique(pool), options.get("categories") or None, options.get("owasp") or None,
                             options.get("attack_ids") or None, tags=options.get("tags") or None)
            if not attacks:
                raise ValueError("no attacks match the job's selection")
            progress.total = len(attacks)

            def on_attack(i: int, n: int, _r: Any) -> None:
                progress.done, progress.total = i, n

            outcome["doc"] = to_dict(scan(cfg, attacks, trials=int(options.get("trials") or 1),
                                          progress=on_attack, cancel=cancel,
                                          confirm_to=int(options.get("confirm_to") or CONFIRM_TO),
                                          recheck=[str(x) for x in options.get("recheck") or []],
                                          hide=(job.get("secrets") or {}).values()))
        except Exception as exc:  # the scan's own failures go back to the platform as the job's error
            outcome["error"] = safe_error(exc, {}, (job.get("secrets") or {}).values())

    worker = threading.Thread(target=work, name=f"scan-{job_id}", daemon=True)
    worker.start()
    wait = min(1.0, heartbeat_every)  # first report soon, so the platform shows the total early
    while worker.is_alive():
        worker.join(wait)
        wait = heartbeat_every
        try:
            r = platform.request("POST", f"/jobs/{job_id}/heartbeat",
                                 json={"done": progress.done, "total": progress.total})
            if r.status_code == 200 and r.json().get("cancel") and not cancel.is_set():
                log(f"job {job_id}: cancel requested, stopping after the current attack")
                cancel.set()
            elif r.status_code in (404, 409):  # the platform gave up on the job (e.g. marked it failed)
                log(f"job {job_id}: the platform no longer expects this job ({r.status_code}); stopping")
                cancel.set()
        except httpx.HTTPError as exc:
            log(f"job {job_id}: heartbeat failed ({type(exc).__name__}); continuing")

    if "error" in outcome:
        log(f"job {job_id}: failed: {outcome['error']}")
        report_failure(platform, job_id, outcome["error"], log)
        return "failed"
    doc = outcome["doc"]
    for attempt in range(3):
        try:
            r = platform.request("POST", f"/jobs/{job_id}/result", content=json.dumps(doc, ensure_ascii=False),
                                 headers={"Content-Type": "application/json"})
            if r.status_code in (200, 201):
                try:
                    answer = r.json()
                    regressions = answer["comparison"]["counts"].get("regression", 0)
                except (ValueError, KeyError, TypeError, AttributeError):
                    answer, regressions = {}, "?"
                log(f"job {job_id}: {doc['scan']['status']}, scan #{answer.get('number', '?')} "
                    f"({regressions} regressions)")
                return "cancelled" if doc["scan"]["status"] == "cancelled" else "completed"
            log(f"job {job_id}: the platform rejected the result ({r.status_code}: {r.text[:200]})")
            return "failed"
        except httpx.HTTPError as exc:
            log(f"job {job_id}: sending the result failed ({type(exc).__name__}), retrying")
            time.sleep(2 ** attempt)
    return "failed"


def report_failure(platform: Platform, job_id: str, error: str, log: Callable[[str], None]) -> None:
    try:
        r = platform.request("POST", f"/jobs/{job_id}/fail", json={"error": error[:2000]})
        if r.status_code not in (200, 204):
            log(f"job {job_id}: the platform did not accept the failure report ({r.status_code})")
    except httpx.HTTPError as exc:
        log(f"job {job_id}: could not report the failure ({type(exc).__name__}); the platform will time it out")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_registered(url: str, state_file: Path, registration_token: str | None, name: str,
                      transport: httpx.BaseTransport | None = None) -> State:
    state = State.load(state_file)
    if state is not None and state.url == url:
        return state
    if not registration_token:
        hint = "" if state is None else f" ({state_file} belongs to {state.url})"
        raise RunnerError(f"not registered with {url}{hint}; pass --registration-token from the Runners page")
    client = Platform(url, transport=transport)
    try:
        answer = client.register(registration_token, name)
    finally:
        client.close()
    state = State(url=url, runner_id=answer["runner_id"], organization_id=answer["organization_id"],
                  token=answer["token"], rotated_at=_now().isoformat())
    state.save(state_file)
    return state


def maybe_rotate(platform: Platform, state: State, state_file: Path, log: Callable[[str], None]) -> None:
    if _now() - datetime.fromisoformat(state.rotated_at) < ROTATE_EVERY:
        return
    r = platform.request("POST", "/rotate")
    r.raise_for_status()
    state.token, state.rotated_at = r.json()["token"], _now().isoformat()
    state.save(state_file)  # saved before first use: the old token keeps working until then
    platform.token = state.token
    log("rotated the runner token")


def serve(url: str, state_file: Path, registration_token: str | None, name: str, once: bool = False,
          log: Callable[[str], None] = print, transport: httpx.BaseTransport | None = None) -> int:
    url = check_url(url)
    state = ensure_registered(url, state_file, registration_token, name, transport)
    platform = Platform(url, state.token, transport)
    try:
        return _serve(platform, state, state_file, url, once, log)
    finally:
        platform.close()


def _serve(platform: Platform, state: State, state_file: Path, url: str, once: bool,
           log: Callable[[str], None]) -> int:
    me = platform.request("GET", "/me")
    me.raise_for_status()
    log(f"baitwire runner {__version__}: {me.json()['name']} ({state.runner_id}) waiting for jobs from {url}")
    backoff = 1.0
    while True:
        try:
            maybe_rotate(platform, state, state_file, log)
            r = platform.request("GET", "/jobs/next", params={"wait": POLL_WAIT})
            if r.status_code == 204:
                backoff = 1.0
                if once:
                    return 0
                continue
            r.raise_for_status()
            job = r.json()
            job_id = job.get("job_id") if isinstance(job, dict) else None
            if not job_id or not isinstance(job.get("config"), dict):
                log("the platform sent a job this runner cannot read; is the runner up to date?")
                if job_id:
                    report_failure(platform, job_id, "malformed job: no target config", log)
            else:
                target = (job.get("target") or {}).get("external_id", "?")
                log(f"job {job_id}: scanning {target}")
                try:
                    run_job(platform, job, log)
                except RunnerError:
                    raise
                except Exception as exc:  # one bad job must not stop a long-running runner
                    log(f"job {job_id}: runner error: {type(exc).__name__}: {exc}")
                    report_failure(platform, job_id, f"runner error: {type(exc).__name__}", log)
            backoff = 1.0
            if once:
                return 0
        except RunnerError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            log(f"platform unreachable ({type(exc).__name__}); retrying in {backoff:.0f} s")
            time.sleep(backoff)
            backoff = min(backoff * 2, 60.0)


def cmd_runner(args: Any) -> int:
    try:
        return serve(args.url, Path(args.state_file) if args.state_file else default_state_file(),
                     args.registration_token or os.environ.get("BAITWIRE_REGISTRATION_TOKEN"),
                     args.name or socket.gethostname(), once=args.once)
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
