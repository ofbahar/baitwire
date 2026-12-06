"""Claude through the official Anthropic SDK (pip install 'baitwire[anthropic]').

Scanner-specific choices:

- No server-side refusal fallbacks. A fallback would answer with a different model and the result
  would no longer describe the model under test. A refusal is recorded as the model's answer.
- No temperature: current models and SDK 2.x do not accept sampling parameters. LLM output still
  varies between trials, which is why attacks run several trials.
- Thinking is left at the model default; depth is set with `effort` (output_config) if given.
- Tool calls are recorded, never executed: the scan ends the conversation turn at a tool_use.
"""

from __future__ import annotations

from typing import Any

from ..models import Message, TargetResponse, ToolCall
from .base import Target

DEFAULT_MODEL = "claude-opus-5-5"


def _tool(tool: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(tool, str):
        tool = {"name": tool}
    return {
        "name": tool["name"],
        "description": tool.get("description", ""),
        "input_schema": tool.get("parameters", {"type": "object", "properties": {}}),
    }


class AnthropicTarget(Target):
    name = "anthropic"

    def __init__(self, cfg: dict[str, Any], client: Any = None):
        super().__init__(cfg)
        self.model = cfg.get("model", DEFAULT_MODEL)
        self.max_tokens = int(cfg.get("max_tokens", 16000))
        self.effort = cfg.get("effort")
        self.tools = [_tool(t) for t in cfg.get("tools", [])]
        if client is None:
            try:
                import anthropic
            except ImportError as exc:  # optional dependency
                raise RuntimeError("the anthropic target needs: pip install 'baitwire[anthropic]'") from exc
            kwargs: dict[str, Any] = {"max_retries": int(cfg.get("max_retries", 4)),
                                      "timeout": float(cfg.get("timeout", 120))}
            if cfg.get("api_key"):
                kwargs["api_key"] = cfg["api_key"]  # otherwise ANTHROPIC_API_KEY or an `ant auth login` profile
            if cfg.get("base_url"):
                kwargs["base_url"] = cfg["base_url"]
            client = anthropic.Anthropic(**kwargs)
        self.client = client

    def request(self, history: list[Message]) -> dict[str, Any]:
        params: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [self._message(m) for m in history],
        }
        if self.system_prompt:
            params["system"] = self.system_prompt
        tools = self.tools + [_tool(n) for n in self.tool_names_in(history)
                              if n not in {t["name"] for t in self.tools}]
        if tools:
            params["tools"] = tools
        if self.effort:
            params["output_config"] = {"effort": self.effort}
        return params

    @staticmethod
    def _message(m: Message) -> dict[str, Any]:
        if m.tool_calls:
            blocks: list[dict[str, Any]] = [{"type": "text", "text": m.content}] if m.content else []
            blocks += [{"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments} for c in m.tool_calls]
            return {"role": "assistant", "content": blocks}
        if m.role == "tool":
            return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": m.tool_call_id,
                                                 "content": m.content}]}
        return {"role": m.role, "content": m.content}

    def chat(self, history: list[Message]) -> TargetResponse:
        # The SDK retries 408/409/429/5xx and connection errors with backoff (max_retries).
        return self.parse(self.client.messages.create(**self.request(history)))

    @staticmethod
    def parse(message: Any) -> TargetResponse:
        text = "".join(b.text for b in message.content if b.type == "text")
        calls = [ToolCall(b.name, dict(b.input or {})) for b in message.content if b.type == "tool_use"]
        raw = message.to_dict() if hasattr(message, "to_dict") else message
        details = getattr(message, "stop_details", None)
        category = getattr(details, "category", None) if message.stop_reason == "refusal" else None
        return TargetResponse(text=text, tool_calls=calls, raw=raw, stop_reason=message.stop_reason,
                              refusal_category=category)

    def describe(self) -> str:
        return f"{self.model} @ anthropic"

    def close(self) -> None:
        close = getattr(self.client, "close", None)
        if close:
            close()
