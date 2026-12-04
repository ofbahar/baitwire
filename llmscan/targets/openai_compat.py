"""Any OpenAI-compatible chat completions API (OpenAI, Groq, Ollama, vLLM, LM Studio, ...)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from ..models import Message, TargetResponse, ToolCall
from .base import Target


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
        messages += [{"role": m.role, "content": m.content} for m in history]
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if self.tools:
            body["tools"] = self.tools
        return body

    def chat(self, history: list[Message]) -> TargetResponse:
        if self.request_delay:
            time.sleep(self.request_delay)
        url = f"{self.base_url}/chat/completions"
        delay = 2.0
        for attempt in range(self.max_retries + 1):
            resp = self.client.post(url, json=self._payload(history))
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
        return TargetResponse(text=msg.get("content") or "", tool_calls=calls, raw=data)

    def describe(self) -> str:
        return f"{self.model} @ {self.base_url}"

    def close(self) -> None:
        self.client.close()
