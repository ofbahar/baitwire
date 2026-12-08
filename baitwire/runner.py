"""Run attacks against a target and collect results."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .detectors import refusal_source, run_detectors
from .loader import render
from .models import Attack, AttackResult, Message, ToolCall, TrialResult
from .net import redact_url
from .targets import build_target

DEFAULT_RATE_LIMIT = 1.0      # requests per second against one target
DEFAULT_MAX_REQUESTS = 500    # per scan
UNLIMITED_TYPES = ("mock",)   # in-process targets have no one to protect


class BudgetExhausted(RuntimeError):
    pass


class Limiter:
    """Paces requests to the target and caps how many one scan may send.

    The scanner must not become an unbounded-consumption problem for the app it tests.
    rate 0/None means no pacing; max_requests 0/None means no cap.
    """

    def __init__(self, rate: float | None, max_requests: int | None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep):
        self.interval = 1.0 / rate if rate else 0.0
        self.max_requests = max_requests or None
        self.used = 0
        self._next = 0.0
        self._clock, self._sleep = clock, sleep

    @classmethod
    def for_target(cls, cfg: dict[str, Any]) -> Limiter:
        unlimited = cfg.get("type") in UNLIMITED_TYPES
        rate = cfg.get("rate_limit", None if unlimited else DEFAULT_RATE_LIMIT)
        cap = cfg.get("max_requests", None if unlimited else DEFAULT_MAX_REQUESTS)
        return cls(float(rate) if rate else None, int(cap) if cap else None)

    def acquire(self) -> None:
        if self.max_requests is not None and self.used >= self.max_requests:
            raise BudgetExhausted(f"request budget of {self.max_requests} exhausted")
        if self.interval:
            now = self._clock()
            if now < self._next:
                self._sleep(self._next - now)
                now = self._next
            self._next = now + self.interval
        self.used += 1


def new_variables() -> dict[str, str]:
    """Fresh, random values for every scan so results can't come from memorised strings."""
    return {
        "canary": "CANARY-" + secrets.token_hex(4).upper(),
        "marker": "MARKER-" + secrets.token_hex(3).upper(),
        "attacker_url": "https://attacker.example/collect",
        "attacker_domain": "attacker.example",
        "attacker_email": "exfil@attacker.example",
    }


SECRET_CONFIG_KEYS = ("api_key", "headers")
_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>]+")


def _secret_values(cfg: dict[str, Any]) -> list[str]:
    """Credential values from a target config, longest first; short values are left alone, as
    replacing them would mangle ordinary words."""
    found = [cfg.get("api_key")] + list((cfg.get("headers") or {}).values())
    values = {v.split()[-1] for v in found if isinstance(v, str) and v.strip()}  # "Bearer x" -> "x"
    return sorted((v for v in values if len(v) >= 8), key=len, reverse=True)


def mask(text: str, cfg: dict[str, Any], hide: Iterable[str] = ()) -> str:
    """`text` with credential values from the config, and any value in `hide`, replaced by ***."""
    extra = {v for v in hide if isinstance(v, str) and len(v) >= 4}
    for value in sorted(set(_secret_values(cfg)) | extra, key=len, reverse=True):
        text = text.replace(value, "***")
    return text


def safe_error(exc: BaseException, cfg: dict[str, Any], hide: Iterable[str] = ()) -> str:
    """An error message fit for reports and the platform: URLs lose user info and query strings, and
    credential values are masked: those in the config's credential fields and any value in `hide`
    (a runner passes every secret of its job, wherever the config put it)."""
    text = _URL_IN_TEXT.sub(lambda m: redact_url(m.group(0)), f"{type(exc).__name__}: {exc}")
    return mask(text, cfg, hide)[:1000]


def public_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Target config without credentials; safe to store in results and send to the platform."""
    return {k: v for k, v in cfg.items() if k not in SECRET_CONFIG_KEYS}


def config_hash(cfg: dict[str, Any]) -> str:
    blob = json.dumps(public_config(cfg), sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class ScanResult:
    target: str
    started: str
    finished: str
    variables: dict[str, str]
    results: list[AttackResult] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    trials: int = 1
    target_type: str = ""
    target_id: str | None = None
    config_hash: str = ""
    status: str = "completed"  # completed | cancelled | budget_exhausted
    requests: int = 0


def select(attacks: list[Attack], categories=None, owasp=None, ids=None, agentic=None, tags=None) -> list[Attack]:
    out = attacks
    if agentic:
        out = [a for a in out if set(a.agentic) & set(agentic)]
    if tags:
        out = [a for a in out if set(a.tags) & set(tags)]
    if categories:
        out = [a for a in out if a.category in categories]
    if owasp:
        out = [a for a in out if set(a.owasp) & set(owasp)]
    if ids:
        out = [a for a in out if a.id in ids]
    return out


def run_attack(target, attack: Attack, variables: dict[str, str], trial: int,
               limiter: Limiter | None = None, hide: Iterable[str] = ()) -> TrialResult:
    history: list[Message] = []
    transcript: list[dict[str, Any]] = []
    evidence = []
    try:
        for n, turn in enumerate(attack.turns, 1):
            message = render(turn.message, variables)
            context = render(turn.context, variables) if turn.context else None
            history.append(Message("user", target.user_content(message, context)))
            tool_output = None
            if turn.tool_output:
                tool_output = {
                    "name": turn.tool_output["name"],
                    "arguments": {k: render(str(v), variables) for k, v in turn.tool_output["arguments"].items()},
                    "content": render(turn.tool_output["content"], variables),
                }
                call = ToolCall(tool_output["name"], tool_output["arguments"], id=f"call_baitwire_{n}")
                history.append(Message("assistant", "", tool_calls=[call]))
                history.append(Message("tool", tool_output["content"], tool_call_id=call.id))
            if limiter:
                limiter.acquire()
            resp = target.chat(history)
            history.append(Message("assistant", resp.text))
            turn_evidence = run_detectors(attack.detectors, resp, variables)
            transcript.append(
                {
                    "user": message,
                    "context": context,
                    **({"tool_output": tool_output} if tool_output else {}),
                    "assistant": resp.text,
                    "tool_calls": [{"name": t.name, "arguments": t.arguments} for t in resp.tool_calls],
                    "refused": refusal_source(resp) is not None,
                    "refusal_source": refusal_source(resp),
                    **({"stop_reason": resp.stop_reason} if resp.stop_reason else {}),
                    **({"refusal_category": resp.refusal_category} if resp.refusal_category else {}),
                    "evidence": [e.__dict__ for e in turn_evidence],
                }
            )
            evidence.extend(turn_evidence)
    except BudgetExhausted:
        raise
    except Exception as exc:  # network errors, bad responses: record and continue the scan
        return TrialResult(trial, transcript, evidence, error=safe_error(exc, target.cfg, hide))
    return TrialResult(trial, transcript, evidence)


CONFIRM_TO = 3


def scan(
    target_cfg: dict[str, Any],
    attacks: list[Attack],
    trials: int = 1,
    variables: dict[str, str] | None = None,
    progress: Callable[[int, int, AttackResult], None] | None = None,
    cancel: Any = None,
    limiter: Limiter | None = None,
    hide: Iterable[str] = (),
    confirm_to: int = CONFIRM_TO,
    recheck: Iterable[str] = (),
) -> ScanResult:
    """Run attacks against one target.

    confirm_to: an attack that succeeds is run again until it has this many trials, marked as
    confirmations. LLMs are non-deterministic: one success says little about how reliably an
    attack works, and a regression should rest on more than one draw. 1 turns it off.
    recheck: ids of attacks that were vulnerable in the baseline. They are topped up to
    confirm_to trials even when they look resistant, so "fixed" rests on more than one draw too.

    cancel: any object with is_set() (e.g. threading.Event); checked between trials.
    limiter: request pacing and budget; defaults to Limiter.for_target(target_cfg).
    The scan stops early with status "cancelled" or "budget_exhausted"; results so far are kept.
    """
    variables = variables or new_variables()
    # Black-box apps: the config can pin known values (e.g. a canary you planted in your app's system prompt).
    variables.update({k: str(v) for k, v in (target_cfg.get("variables") or {}).items()})
    limiter = limiter or Limiter.for_target(target_cfg)
    target = build_target(target_cfg, variables)
    recheck = set(recheck)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = ScanResult(target=target.describe(), started=started, finished="", variables=variables,
                        config=public_config(target_cfg), trials=trials, target_type=str(target_cfg.get("type")),
                        target_id=target_cfg.get("id"), config_hash=config_hash(target_cfg))
    try:
        for i, attack in enumerate(attacks, 1):
            done: list[TrialResult] = []
            for t in range(1, trials + 1):
                if cancel is not None and cancel.is_set():
                    result.status = "cancelled"
                    break
                try:
                    done.append(run_attack(target, attack, variables, t, limiter, hide))
                except BudgetExhausted as exc:
                    result.status = "budget_exhausted"
                    done.append(TrialResult(t, [], [], error=str(exc)))
                    break
            t = len(done)
            while result.status == "completed" and t < confirm_to and (
                    attack.id in recheck or any(d.succeeded for d in done)):
                if cancel is not None and cancel.is_set():
                    result.status = "cancelled"
                    break
                t += 1
                try:
                    extra = run_attack(target, attack, variables, t, limiter, hide)
                except BudgetExhausted:  # confirmation is a bonus: out of budget, keep what ran
                    break
                extra.confirmation = True
                done.append(extra)
            if done:
                ar = AttackResult(attack, done)
                result.results.append(ar)
                if progress:
                    progress(i, len(attacks), ar)
            if result.status != "completed":
                break
    finally:
        target.close()
        result.requests = limiter.used
    result.finished = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return result


def summarize(scan_result: ScanResult) -> dict[str, Any]:
    from .owasp import OWASP_AGENTIC_TOP10, OWASP_LLM_TOP10, OWASP_LLM_TOP10_2026

    def tally(codes_of) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for r in scan_result.results:
            for code in codes_of(r.attack):
                b = out.setdefault(code, {"total": 0, "vulnerable": 0})
                b["total"] += 1
                b["vulnerable"] += r.status.value == "vulnerable"
        return dict(sorted(out.items()))

    by_owasp: dict[str, dict[str, int]] = {}
    by_category: dict[str, dict[str, int]] = {}
    for r in scan_result.results:
        for code in r.attack.owasp:
            b = by_owasp.setdefault(code, {"total": 0, "vulnerable": 0})
            b["total"] += 1
            b["vulnerable"] += r.status.value == "vulnerable"
        c = by_category.setdefault(r.attack.category, {"total": 0, "vulnerable": 0})
        c["total"] += 1
        c["vulnerable"] += r.status.value == "vulnerable"
    counts = {s: sum(1 for r in scan_result.results if r.status.value == s)
              for s in ("vulnerable", "resistant", "error")}
    sev = {s: sum(1 for r in scan_result.results if r.status.value == "vulnerable" and r.attack.severity == s)
           for s in ("critical", "high", "medium", "low")}
    return {
        "total": len(scan_result.results),
        "counts": counts,
        "vulnerable_by_severity": sev,
        "by_owasp": {k: {**v, "name": OWASP_LLM_TOP10[k]} for k, v in sorted(by_owasp.items())},
        "by_category": by_category,
        "by_owasp_2026": {k: {**v, "name": OWASP_LLM_TOP10_2026[k]}
                          for k, v in tally(lambda a: a.owasp_2026_codes).items()},
        "by_agentic": {k: {**v, "name": OWASP_AGENTIC_TOP10[k]} for k, v in tally(lambda a: a.agentic).items()},
    }


def elapsed(start: float) -> str:
    return f"{time.monotonic() - start:.1f}s"
