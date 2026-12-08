"""Compare a scan with a baseline scan (both results/v1 documents).

Per attack, the change is one of:

- regression: resistant in the baseline, vulnerable now in most trials, same attack content
- new:        vulnerable now, but nothing reliable to compare with: the attack was added, its
              content changed, the baseline trial errored, or it succeeds only in some trials
              (then the baseline's resistant result may just have been a lucky draw)
- persisting: vulnerable in both
- fixed:      vulnerable in the baseline, resistant now, same attack content
- unchanged:  everything else (resistant in both, errors, attacks that changed and are not vulnerable)

Only regressions fail CI by default; a pack update or a new attack is not a regression.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .report import SCHEMA

CHANGES = ("regression", "new", "persisting", "fixed", "unchanged")


class BaselineError(ValueError):
    pass


def load_results(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"{path}: cannot read results: {exc}") from exc
    if doc.get("schema") != SCHEMA:
        raise BaselineError(f"{path}: not a {SCHEMA} document (schema: {doc.get('schema')!r})")
    return doc


def mostly(success_rate: float) -> bool:
    """A regression needs the attack to work in most trials, not in one lucky draw."""
    return success_rate > 0.5


def _change(cur: dict[str, Any], base: dict[str, Any] | None) -> str:
    comparable = base is not None and base["attack_hash"] == cur["attack_hash"]
    if cur["status"] == "vulnerable":
        if not comparable or base["status"] == "error":
            return "new"
        if base["status"] == "vulnerable":
            return "persisting"
        return "regression" if mostly(cur.get("success_rate", 1.0)) else "new"
    if cur["status"] == "resistant" and comparable and base["status"] == "vulnerable":
        return "fixed"
    return "unchanged"


def compare(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Returns the `comparison` section of a results/v1 document."""
    base_by_id = {r["id"]: r for r in baseline.get("results", [])}
    items = [{"id": r["id"], "change": _change(r, base_by_id.get(r["id"]))} for r in current.get("results", [])]
    counts = {c: sum(1 for i in items if i["change"] == c) for c in CHANGES}
    return {"baseline_scan_id": baseline.get("scan", {}).get("id"), "counts": counts, "items": items}


def gate(current: dict[str, Any], threshold: str, scope: str) -> list[dict[str, Any]]:
    """Findings that should fail a CI run.

    scope "regressions" uses the document's comparison (only regressions count); without a
    comparison there is nothing to regress from, so nothing fails. scope "all" counts every
    vulnerable result.

    Either way, results the platform reports as suppressed (an active risk acceptance or a false
    positive mark, in comparison.items[].suppressed) never fail the gate.
    """
    from .models import SEVERITIES

    level = SEVERITIES.index(threshold)
    muted = suppressed(current)
    vulnerable = [r for r in current["results"]
                  if r["status"] == "vulnerable" and SEVERITIES.index(r["severity"]) >= level
                  and r["id"] not in muted]
    if scope == "all":
        return vulnerable
    changes = {i["id"]: i["change"] for i in (current.get("comparison") or {}).get("items", [])}
    return [r for r in vulnerable if changes.get(r["id"]) == "regression"]


def suppressed(current: dict[str, Any]) -> dict[str, str]:
    """Attack id -> mark kind, for results a platform comparison marks as suppressed."""
    items = (current.get("comparison") or {}).get("items", [])
    return {i["id"]: i["suppressed"] for i in items if i.get("suppressed")}
