from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Any

import httpx

from ..models import Message, TargetResponse

# A reply larger than this is refused instead of read into memory; set max_response_bytes to change it
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_FIELD = re.compile(r"\{\{|\}\}|\{(context|message)\}")


class ResponseTooLarge(Exception):
    pass


def fill_template(template: str, context: str, message: str) -> str:
    """Put context and message into a context_template. Only {context} and {message} are fields;
    {{ and }} stay escapes as in str.format. Unlike str.format, other braces are left alone (no
    attribute or index lookups) and the inserted text is never read as a template."""
    values = {"context": context, "message": message}

    def sub(m: re.Match[str]) -> str:
        if m.group(1):
            return values[m.group(1)]
        return m.group(0)[0]

    return _FIELD.sub(sub, template)


def send_limited(client: httpx.Client, method: str, url: str, max_bytes: int, **kw: Any) -> httpx.Response:
    """Send a request and read at most max_bytes of the (decoded) reply, so a hostile or broken
    endpoint cannot fill the runner's memory."""
    request = client.build_request(method, url, **kw)
    resp = client.send(request, stream=True)
    try:
        declared = resp.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > max_bytes:
            raise ResponseTooLarge(f"the reply is {int(declared)} bytes, over the {max_bytes} byte limit")
        body = bytearray()
        for chunk in resp.iter_bytes():
            body += chunk
            if len(body) > max_bytes:
                raise ResponseTooLarge(f"the reply is over the {max_bytes} byte limit")
    finally:
        resp.close()
    # already decoded: drop the headers that would make httpx decode or check it again
    headers = [(k, v) for k, v in resp.headers.multi_items()
               if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
    return httpx.Response(resp.status_code, headers=headers, content=bytes(body), request=request)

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
        self.max_response_bytes = int(cfg.get("max_response_bytes", MAX_RESPONSE_BYTES))

    def user_content(self, message: str, context: str | None) -> str:
        """How attacker-controlled 'retrieved' context is presented to the model (indirect injection)."""
        if context is None:
            return message
        return fill_template(self.context_template, context, message)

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
                out[user] = Message("user", fill_template(self.context_template, context, out[user].content))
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
