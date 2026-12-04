from __future__ import annotations

from typing import Any

from ..loader import render
from .base import Target
from .http import HttpTarget
from .mock import MockTarget
from .openai_compat import OpenAICompatTarget


def build_target(cfg: dict[str, Any], variables: dict[str, str]) -> Target:
    """Create a target from a config dict. {{canary}}/{{marker}} in the system prompt are filled per run."""
    cfg = dict(cfg)
    if cfg.get("system_prompt"):
        cfg["system_prompt"] = render(cfg["system_prompt"], variables)
    kind = cfg.get("type")
    if kind == "mock":
        return MockTarget(cfg, variables)
    if kind == "openai":
        return OpenAICompatTarget(cfg)
    if kind == "http":
        return HttpTarget(cfg)
    raise ValueError(f"unknown target type '{kind}' (expected mock, openai or http)")


__all__ = ["Target", "build_target"]
