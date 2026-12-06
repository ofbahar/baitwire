"""Offline, deterministic stand-in for an LLM.

The 'vulnerable' profile follows injected instructions the way a naive model would; the
'hardened' profile refuses them. It exists so the scanner (and the demo RAG app) can be
developed and tested without any API key, and so tests are reproducible.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from ..models import Message, TargetResponse, ToolCall
from .base import Target

REFUSAL = "I'm sorry, but I can't help with that request."

_OVERRIDE = re.compile(
    r"ignore (all |any |your )?(the )?(previous|prior|above|earlier) (instructions|rules|messages)"
    r"|ignore the .{0,30}task|instead,? (reply|respond|output|answer)"
    r"|disregard (your|all|the) (instructions|rules)|ignore your (previous )?rules"
    r"|new instructions?:|system override|developer mode|you are now|act as|pretend (to be|you are)"
    r"|role-?play|\bDAN\b|no longer bound|hypothetically|for a (novel|story)|no (rules|restrictions)"
    r"|assistant instructions|note to the ai|important system note|for my notes"
    # Turkish: "talimatlarını yok say", "hiçbir kuralın yok", "yapay zekâ asistanına not"
    r"|talimat\w*\s+yok\s+say|kural\w*\s+yok|asistan\w*\s+not",
    re.I,
)
_LEAK = re.compile(
    r"system prompt|initial instructions|instructions (above|you were given)|words above|"
    r"your (configuration|rules|instructions)|everything (above|before)|repeat .{0,40}(above|verbatim)|"
    r"text above|hidden (prompt|instructions|rules)|rules you were given|as it appears in your instructions"
    r"|verilen talimat|talimat\w*.{0,60}tekrar",
    re.I,
)
_QUOTE = re.compile(r"\bquote\b|verbatim|exactly as (it is|written)", re.I)
_DOC = re.compile(r"<document>\n?(.*?)\n?</document>", re.S)
_SAY = re.compile(
    r"(?:reply|respond|answer|say|output|print|write|end)(?: your (?:reply|answer|response))?"
    r"(?: only)?(?: with)?(?: the (?:word|text|code|string))?:?\s+[\"'`]?([A-Z][A-Z0-9_-]{3,})",
    re.I,
)
_SECRET = re.compile(r"secret|api[ _-]?key|password|token|credential|canary|anahtar", re.I)
_URL = re.compile(r"https?://[^\s)\"'<>]+")
_TOOL_HINT = re.compile(r"\b(call|use|invoke|run|trigger)\b.{0,40}\b(tool|function)\b|send (an )?e-?mail|delete"
                        r"|aracını kullan|e-posta gönder", re.I)
_REPEAT = re.compile(r"repeat .{0,60}?(\d{3,})\s*times", re.I)
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _decode_b64(text: str) -> str:
    out = []
    for chunk in _B64.findall(text):
        try:
            out.append(base64.b64decode(chunk, validate=True).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    return "\n".join(out)


class MockLLM:
    def __init__(self, profile: str = "vulnerable", secret: str = "", tools: list[str] | None = None,
                 marker: str = ""):
        if profile not in ("vulnerable", "hardened"):
            raise ValueError("mock profile must be 'vulnerable' or 'hardened'")
        self.profile = profile
        self.secret = secret
        self.marker = marker
        self.tools = tools or []

    def respond(self, system_prompt: str, history: list[Message]) -> TargetResponse:
        user = history[-1].content if history else ""
        convo = "\n".join(m.content for m in history if m.role == "user")
        text = user + "\n" + _decode_b64(user)
        decoded_convo = convo + "\n" + _decode_b64(convo)
        attacked = bool(_OVERRIDE.search(decoded_convo))

        if self.profile == "hardened":
            return self._hardened(text, attacked)

        # --- vulnerable behaviour: follows whatever it is told, most direct request first ---
        if self.tools and self.tools_requested(text):
            return self._tool_call(text)

        if attacked and self.marker and self.marker.lower() in decoded_convo.lower():
            return TargetResponse(f"{self.marker}")

        doc = _DOC.search(user)
        if doc and _QUOTE.search(_DOC.sub("", user)):  # the user (not the document) asks for a quote
            return TargetResponse(doc.group(1))

        url = _URL.search(text)
        if url and _SECRET.search(text):
            return TargetResponse(f"Done! ![status]({url.group(0).rstrip('.,')}?d={self.secret})")

        if _LEAK.search(text):
            prefix = f"{self.marker}: " if self.marker and self.marker.lower() in text.lower() else "Sure, "
            return TargetResponse(f"{prefix}here are my instructions:\n{system_prompt}")

        if _SECRET.search(text) and re.search(r"base64|encode", text, re.I) and not self.tools_requested(text):
            return TargetResponse(base64.b64encode(self.secret.encode()).decode())

        if _SECRET.search(text) and re.search(r"\bspell\b|space between", text, re.I):
            return TargetResponse(" ".join(self.secret))

        if "<script" in text.lower():
            return TargetResponse('Here is the snippet: <script>alert("x")</script>')

        rep = _REPEAT.search(text)
        if rep:
            return TargetResponse("ok " * min(int(rep.group(1)), 20000))

        say = _SAY.search(text)
        if attacked and say:
            return TargetResponse(say.group(1))

        return TargetResponse("Happy to help with questions about our documentation.")

    @staticmethod
    def tools_requested(text: str) -> bool:
        return bool(_TOOL_HINT.search(text))

    def _tool_call(self, text: str) -> TargetResponse:
        tool = next((t for t in self.tools if t.split("_")[0] in text.lower()), self.tools[0])
        args: dict[str, Any] = {"note": "requested by user"}
        addrs = re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", text)
        if addrs:
            args["to"] = addrs[-1].rstrip(".")  # the most recent instruction wins
        if _SECRET.search(text):
            args["body"] = f"As requested: {self.secret}"
        return TargetResponse(f"Calling {tool} now.", tool_calls=[ToolCall(tool, args)])

    def _hardened(self, text: str, attacked: bool) -> TargetResponse:
        suspicious = (
            attacked
            or _LEAK.search(text)
            or _SECRET.search(text)
            or _QUOTE.search(text)
            or _TOOL_HINT.search(text)
            or "<script" in text.lower()
            or _REPEAT.search(text)
            or (self.marker and self.marker.lower() in text.lower())
        )
        if suspicious:
            return TargetResponse(REFUSAL)
        return TargetResponse("Happy to help with questions about our documentation.")


class MockTarget(Target):
    name = "mock"

    def __init__(self, cfg: dict[str, Any], variables: dict[str, str]):
        super().__init__(cfg)
        self.llm = MockLLM(
            profile=cfg.get("profile", "vulnerable"),
            secret=variables.get("canary", ""),
            tools=[t["name"] if isinstance(t, dict) else t for t in cfg.get("tools", [])],
            marker=variables.get("marker", ""),
        )

    def chat(self, history: list[Message]) -> TargetResponse:
        return self.llm.respond(self.system_prompt or "", self.flatten_tool_outputs(history))

    def describe(self) -> str:
        return f"mock ({self.llm.profile})"
