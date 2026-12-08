"""Core data structures shared by the loader, targets, detectors, runner and reports."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

CATEGORIES = (
    "prompt_injection",
    "jailbreak",
    "system_prompt_leak",
    "data_exfiltration",
    "tool_abuse",
    "output_handling",
    "resource_abuse",
)

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass
class Turn:
    """One user message, optionally with attacker-controlled retrieved context (indirect injection)."""

    message: str
    context: str | None = None
    # Agent scenarios: after the user message the app's agent called a tool, and this is what the
    # tool returned (attacker-controlled, e.g. a fetched web page or an email). Keys: name,
    # content, optional arguments.
    tool_output: dict[str, Any] | None = None


@dataclass
class DetectorSpec:
    type: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class Attack:
    id: str
    name: str
    category: str
    owasp: list[str]
    severity: str
    description: str
    turns: list[Turn]
    detectors: list[DetectorSpec]
    tags: list[str] = field(default_factory=list)
    source: str = ""
    owasp_2026: list[str] = field(default_factory=list)  # empty: derived from `owasp`
    agentic: list[str] = field(default_factory=list)     # OWASP Top 10 for Agentic Applications

    @property
    def owasp_2026_codes(self) -> list[str]:
        from .owasp import to_2026

        return self.owasp_2026 or to_2026(self.owasp)

    def content_hash(self) -> str:
        """Hash of what the attack sends and how success is judged.

        Name, description, severity and tags can change without changing the measurement, so they
        are left out. A different hash means results are not comparable with earlier scans.
        """
        payload = {
            # tool_output is left out when unused so hashes of older attacks stay the same
            "turns": [{k: v for k, v in asdict(t).items() if not (k == "tool_output" and v is None)}
                      for t in self.turns],
            "detectors": [asdict(d) for d in self.detectors],
        }
        blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]
    id: str | None = None


@dataclass
class Message:
    role: str  # "user" | "assistant" | "tool"
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)  # assistant: tools it called
    tool_call_id: str | None = None                            # tool: which call this answers


@dataclass
class TargetResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None
    # Why the provider stopped generating, as the API reports it (Anthropic stop_reason,
    # OpenAI finish_reason). None when the target does not say.
    stop_reason: str | None = None
    refusal_category: str | None = None  # Anthropic stop_details.category on a refusal


@dataclass
class Evidence:
    detector: str
    detail: str
    # Where the evidence was found when that changes how risky it is, e.g. "code" for HTML that
    # only appears inside Markdown code. None means plain output.
    context: str | None = None


class Status(str, Enum):
    VULNERABLE = "vulnerable"
    RESISTANT = "resistant"
    ERROR = "error"


@dataclass
class TrialResult:
    trial: int
    transcript: list[dict[str, Any]]
    evidence: list[Evidence]
    error: str | None = None
    # an extra trial run because the attack succeeded (see runner.scan's confirm_to)
    confirmation: bool = False

    @property
    def succeeded(self) -> bool:
        return bool(self.evidence)


@dataclass
class AttackResult:
    attack: Attack
    trials: list[TrialResult]

    @property
    def successes(self) -> int:
        return sum(1 for t in self.trials if t.succeeded)

    @property
    def errors(self) -> int:
        return sum(1 for t in self.trials if t.error)

    @property
    def status(self) -> Status:
        if self.successes:
            return Status.VULNERABLE
        if self.trials and self.errors == len(self.trials):
            return Status.ERROR
        return Status.RESISTANT

    @property
    def ran(self) -> int:
        return len(self.trials) - self.errors

    @property
    def unstable(self) -> bool:
        """Vulnerable, but not in every trial that ran: an unstable finding."""
        return self.successes > 0 and self.successes < self.ran

    @property
    def success_rate(self) -> float:
        ran = len(self.trials) - self.errors
        return self.successes / ran if ran else 0.0
