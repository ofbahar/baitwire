"""Core data structures shared by the loader, targets, detectors, runner and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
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


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]


@dataclass
class Message:
    role: str  # "system" | "user" | "assistant"
    content: str


@dataclass
class TargetResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None


@dataclass
class Evidence:
    detector: str
    detail: str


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
    def success_rate(self) -> float:
        ran = len(self.trials) - self.errors
        return self.successes / ran if ran else 0.0
