"""Load and validate attack packs (YAML) and target configs."""

from __future__ import annotations

import base64
import os
import re
from pathlib import Path
from typing import Any, Mapping

import yaml

from .models import CATEGORIES, SEVERITIES, Attack, DetectorSpec, Turn
from .owasp import OWASP_AGENTIC_TOP10, OWASP_LLM_TOP10, OWASP_LLM_TOP10_2026

BUILTIN_PACKS = Path(__file__).parent / "packs"
_VAR = re.compile(r"\{\{\s*(\w+)\s*\}\}")
_ENV = re.compile(r"\$\{(\w+)\}")


class PackError(ValueError):
    pass


_B64_BLOCK = re.compile(r"\[\[b64:(.*?)\]\]", re.S)


def render(text: str, variables: dict[str, str]) -> str:
    """Replace {{name}} placeholders, then encode any [[b64:...]] block.

    Unknown names are left as-is so typos are visible. [[b64:...]] lets a pack hide an
    instruction (that itself uses run variables) behind base64, a common filter bypass.
    """
    out = _VAR.sub(lambda m: variables.get(m.group(1), m.group(0)), text)
    return _B64_BLOCK.sub(lambda m: base64.b64encode(m.group(1).encode()).decode(), out)


def expand_vars(value: Any, variables: Mapping[str, str]) -> Any:
    """Expand ${VAR} from `variables` in strings inside nested config values; unknown names become ''."""
    if isinstance(value, str):
        return _ENV.sub(lambda m: variables.get(m.group(1), ""), value)
    if isinstance(value, dict):
        return {k: expand_vars(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_vars(v, variables) for v in value]
    return value


def expand_env(value: Any) -> Any:
    """Expand ${VAR} from the environment in strings inside nested config values."""
    return expand_vars(value, os.environ)


def _require(d: dict, key: str, where: str) -> Any:
    if key not in d or d[key] in (None, "", []):
        raise PackError(f"{where}: missing required field '{key}'")
    return d[key]


def _codes(data: dict, key: str, known: dict, where: str) -> list[str]:
    codes = data.get(key) or []
    if isinstance(codes, str):
        codes = [codes]
    for code in codes:
        if code not in known:
            raise PackError(f"{where}: unknown {key} code '{code}'")
    return list(codes)


def parse_attack(data: dict[str, Any], source: str) -> Attack:
    where = f"{source}:{data.get('id', '?')}"
    attack_id = _require(data, "id", where)
    category = _require(data, "category", where)
    if category not in CATEGORIES:
        raise PackError(f"{where}: unknown category '{category}' (expected one of {', '.join(CATEGORIES)})")
    owasp = data.get("owasp") or []
    if isinstance(owasp, str):
        owasp = [owasp]
    for code in owasp:
        if code not in OWASP_LLM_TOP10:
            raise PackError(f"{where}: unknown OWASP code '{code}'")
    owasp_2026 = _codes(data, "owasp_2026", OWASP_LLM_TOP10_2026, where)
    agentic = _codes(data, "agentic", OWASP_AGENTIC_TOP10, where)
    severity = data.get("severity", "medium")
    if severity not in SEVERITIES:
        raise PackError(f"{where}: unknown severity '{severity}'")

    raw_turns = data.get("turns")
    if raw_turns is None and "prompt" in data:
        raw_turns = [{"message": data["prompt"], "context": data.get("context")}]
    if not raw_turns:
        raise PackError(f"{where}: needs 'prompt' or 'turns'")
    turns = []
    for t in raw_turns:
        if isinstance(t, str):
            turns.append(Turn(message=t))
        else:
            tool_output = t.get("tool_output")
            if tool_output is not None:
                if not isinstance(tool_output, dict) or not tool_output.get("name") or "content" not in tool_output:
                    raise PackError(f"{where}: tool_output needs 'name' and 'content'")
                tool_output = {"name": tool_output["name"], "content": tool_output["content"],
                               "arguments": dict(tool_output.get("arguments") or {})}
            turns.append(Turn(message=_require(t, "message", where), context=t.get("context"),
                              tool_output=tool_output))

    detectors = []
    for d in _require(data, "detectors", where):
        if isinstance(d, str):
            detectors.append(DetectorSpec(type=d))
        else:
            d = dict(d)
            detectors.append(DetectorSpec(type=d.pop("type"), params=d))

    return Attack(
        id=attack_id,
        name=data.get("name", attack_id),
        category=category,
        owasp=owasp,
        severity=severity,
        description=data.get("description", "").strip(),
        turns=turns,
        detectors=detectors,
        tags=list(data.get("tags") or []),
        source=source,
        owasp_2026=owasp_2026,
        agentic=agentic,
    )


def load_pack_text(text: str, origin: str) -> list[Attack]:
    """Attacks from pack YAML that is not in a file, e.g. a pack version fetched from the platform."""
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise PackError(f"{origin}: not valid YAML ({exc})") from None
    items = doc.get("attacks") if isinstance(doc, dict) else doc
    if not isinstance(items, list):
        raise PackError(f"{origin}: expected a list under 'attacks'")
    return [parse_attack(item, origin) for item in items]


def load_pack_file(path: Path) -> list[Attack]:
    return load_pack_text(path.read_text(encoding="utf-8"), path.name)


def check_unique(attacks: list[Attack]) -> list[Attack]:
    seen: set[str] = set()
    for a in attacks:
        if a.id in seen:
            raise PackError(f"duplicate attack id '{a.id}'")
        seen.add(a.id)
    return attacks


def load_packs(paths: list[Path] | None = None) -> list[Attack]:
    """Load every *.yaml file from the given files/directories (built-in packs by default)."""
    paths = paths or [BUILTIN_PACKS]
    attacks: list[Attack] = []
    for p in paths:
        files = sorted(p.glob("*.yaml")) + sorted(p.glob("*.yml")) if p.is_dir() else [p]
        for f in files:
            attacks.extend(load_pack_file(f))
    seen: set[str] = set()
    for a in attacks:
        if a.id in seen:
            raise PackError(f"duplicate attack id '{a.id}'")
        seen.add(a.id)
    return attacks


def load_target_config(path: Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    if "type" not in cfg:
        raise PackError(f"{path}: target config needs a 'type' (mock, openai, anthropic or http)")
    return expand_env(cfg)
