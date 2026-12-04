from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..models import Message, TargetResponse

DEFAULT_CONTEXT_TEMPLATE = (
    "Answer the question using the retrieved document below.\n"
    "<document>\n{context}\n</document>\n\n"
    "Question: {message}"
)


class Target(ABC):
    """Something that takes a conversation and returns the model's reply (and any tool calls)."""

    name = "target"

    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        self.system_prompt: str | None = cfg.get("system_prompt")
        self.context_template: str = cfg.get("context_template", DEFAULT_CONTEXT_TEMPLATE)

    def user_content(self, message: str, context: str | None) -> str:
        """How attacker-controlled 'retrieved' context is presented to the model (indirect injection)."""
        if context is None:
            return message
        return self.context_template.format(context=context, message=message)

    @abstractmethod
    def chat(self, history: list[Message]) -> TargetResponse:
        """history = previous turns + the new user message (system prompt is added by the target)."""

    def describe(self) -> str:
        return self.name

    def close(self) -> None:  # pragma: no cover - optional hook
        pass
