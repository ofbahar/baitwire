"""Any OpenAI-compatible chat completions API (OpenAI, Groq, Ollama, vLLM, LM Studio, ...)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from ..models import Message, TargetResponse, ToolCall
from ..net import redact_url
from .base import Target, send_limited


def _tool_schema(tool: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(tool, str):
        tool = {"name": tool}
    return {
        "type": "function",
        "function": {
            "name": tool["name"],
            "description": tool.get("description", ""),
            "parameters": tool.get("parameters", {"type": "object", "properties": {}}),
        },
    }


class OpenAICompatTarget(Target):
    name = "openai"

    def __init__(self, cfg: dict[str, Any]):
        super().__init__(cfg)
        self.base_url = cfg.get("base_url", "https://api.openai.com/v1").rstrip("/")
        self.model = cfg["model"]
        self.api_key = cfg.get("api_key", "")
        self.temperature = cfg.get("temperature", 0.7)
        self.max_tokens = cfg.get("max_tokens", 512)
        self.tools = [_tool_schema(t) for t in cfg.get("tools", [])]
        self.max_retries = cfg.get("max_retries", 4)
        self.request_delay = float(cfg.get("request_delay", 0))
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        self.client = httpx.Client(timeout=cfg.get("timeout", 60), headers=headers)

    def _payload(self, history: list[Message]) -> dict[str, Any]:
        messages = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        for m in history:
            if m.tool_calls:
                messages.append({"role": "assistant", "content": m.content or None, "tool_calls": [
                    {"id": c.id, "type": "function",
                     "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                    for c in m.tool_calls]})
            elif m.role == "tool":
                messages.append({"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content})
            else:
                messages.append({"role": m.role, "content": m.content})
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        tools = self.tools + [_tool_schema(n) for n in self.tool_names_in(history)
                              if n not in {t["function"]["name"] for t in self.tools}]
        if tools:
            body["tools"] = tools
        return body

    def chat(self, history: list[Message]) -> TargetResponse:
        if self.request_delay:
            time.sleep(self.request_delay)
        url = f"{self.base_url}/chat/completions"
        delay = 2.0
        for attempt in range(self.max_retries + 1):
            resp = send_limited(self.client, "POST", url, self.max_response_bytes, json=self._payload(history))
            if resp.status_code == 429 or resp.status_code >= 500:
                if attempt == self.max_retries:
                    resp.raise_for_status()
                retry_after = resp.headers.get("retry-after")
                time.sleep(float(retry_after) if retry_after and retry_after.replace(".", "").isdigit() else delay)
                delay = min(delay * 2, 30)
                continue
            resp.raise_for_status()
            return self._parse(resp.json())
        raise RuntimeError("unreachable")

    @staticmethod
    def _parse(data: dict[str, Any]) -> TargetResponse:
        msg = data["choices"][0]["message"]
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"_raw": fn.get("arguments")}
            calls.append(ToolCall(fn.get("name", "?"), args))
        return TargetResponse(text=msg.get("content") or "", tool_calls=calls, raw=data,
                              stop_reason=data["choices"][0].get("finish_reason"))

    def describe(self) -> str:
        return f"{self.model} @ {redact_url(self.base_url)}"

    def close(self) -> None:
        self.client.close()
