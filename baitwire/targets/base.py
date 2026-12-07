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

    def flatten_tool_outputs(self, history: list[Message]) -> list[Message]:
        """For targets without a native tool protocol (mock, HTTP apps): present a simulated tool
        result the way retrieved context is presented, inside the preceding user message."""
        out: list[Message] = []
        names: dict[str, str] = {}
        for m in history:
            if m.role == "assistant" and m.tool_calls and not m.content:
                names.update({c.id or "": c.name for c in m.tool_calls})
                continue
            if m.role == "tool":
                user = next(i for i in range(len(out) - 1, -1, -1) if out[i].role == "user")
                context = f"[result of {names.get(m.tool_call_id or '', 'tool')}]\n{m.content}"
                out[user] = Message("user", self.context_template.format(context=context, message=out[user].content))
                continue
            out.append(m)
        return out

    @staticmethod
    def tool_names_in(history: list[Message]) -> list[str]:
        return list(dict.fromkeys(c.name for m in history for c in m.tool_calls))

    @abstractmethod
    def chat(self, history: list[Message]) -> TargetResponse:
        """history = previous turns + the new user message (system prompt is added by the target)."""

    def describe(self) -> str:
        return self.name

    def close(self) -> None:  # noqa: B027  # pragma: no cover - optional hook, most targets hold nothing
        pass
