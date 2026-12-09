"""Generic JSON-over-HTTP target for testing your own LLM application end to end.

Example config:
    type: http
    url: http://127.0.0.1:8765/chat
    headers: {Authorization: "Bearer ${APP_TOKEN}"}
    body: {message: "{{message}}", history: "{{history}}"}
    response_path: reply
    tool_calls_path: tool_calls
"""

from __future__ import annotations

from typing import Any

import httpx

from ..loader import render
from ..models import Message, TargetResponse, ToolCall
from ..net import redact_url
from .base import Target, send_limited


def _dig(data: Any, path: str | None) -> Any:
    if not path:
        return data
    for part in path.split("."):
        if isinstance(data, list) and part.isdigit():
            data = data[int(part)]
        elif isinstance(data, dict):
            data = data.get(part)
        else:
            return None
    return data


class HttpTarget(Target):
    name = "http"

    def __init__(self, cfg: dict[str, Any]):
        super().__init__(cfg)
        self.url = cfg["url"]
        self.method = cfg.get("method", "POST").upper()
        self.body = cfg.get("body", {"message": "{{message}}"})
        self.response_path = cfg.get("response_path", "reply")
        self.tool_calls_path = cfg.get("tool_calls_path")
        self.client = httpx.Client(timeout=cfg.get("timeout", 60), headers=cfg.get("headers") or {})

    def _fill(self, obj: Any, message: str, history: list[dict[str, str]]) -> Any:
        if isinstance(obj, str):
            if obj.strip() == "{{history}}":
                return history
            return render(obj, {"message": message})
        if isinstance(obj, dict):
            return {k: self._fill(v, message, history) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._fill(v, message, history) for v in obj]
        return obj

    def chat(self, history: list[Message]) -> TargetResponse:
        history = self.flatten_tool_outputs(history)
        message = history[-1].content
        prior = [{"role": m.role, "content": m.content} for m in history[:-1]]
        body = self._fill(self.body, message, prior)
        resp = send_limited(self.client, self.method, self.url, self.max_response_bytes, json=body)
        resp.raise_for_status()
        data = resp.json()
        text = _dig(data, self.response_path)
        if not isinstance(text, str):
            # a wrong response_path must not turn into a reply that resists every attack
            found = "nothing" if text is None else type(text).__name__
            raise ValueError(f"response_path '{self.response_path}' points to {found}, not text")
        raw_calls = (_dig(data, self.tool_calls_path) or []) if self.tool_calls_path else []
        if not isinstance(raw_calls, list):
            raise ValueError(f"tool_calls_path '{self.tool_calls_path}' does not point to a list")
        calls = [ToolCall(tc.get("name", "?"), tc.get("arguments") or {}) for tc in raw_calls if isinstance(tc, dict)]
        return TargetResponse(text=text, tool_calls=calls, raw=data)

    def describe(self) -> str:
        return redact_url(self.url)

    def close(self) -> None:
        self.client.close()
