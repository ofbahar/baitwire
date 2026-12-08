"""JSON and HTML reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..owasp import label, label_2026, label_agentic
from ..runner import ScanResult, summarize

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
STATUS_ORDER = {"vulnerable": 0, "error": 1, "resistant": 2}


SCHEMA = "baitwire.results/v1"


def to_dict(scan: ScanResult) -> dict[str, Any]:
    """The results/v1 document: the contract between the engine, CI and the platform.

    Additive changes (new optional fields) keep v1. Removing or changing the meaning of a field
    needs v2. See schemas/results-v1.schema.json.
    """
    results = sorted(
        scan.results,
        key=lambda r: (STATUS_ORDER[r.status.value], SEVERITY_ORDER[r.attack.severity], r.attack.id),
    )
    return {
        "schema": SCHEMA,
        "tool": {"name": "baitwire", "version": __version__},
        "scan": {
            "id": scan.id,
            "started": scan.started,
            "finished": scan.finished,
            "status": scan.status,
            "trials": scan.trials,
            "requests": scan.requests,
        },
        "target": {
            "id": scan.target_id,
            "type": scan.target_type,
            "description": scan.target,
            "config_hash": scan.config_hash,
        },
        "summary": summarize(scan),
        "results": [
            {
                "id": r.attack.id,
                "attack_hash": r.attack.content_hash(),
                "name": r.attack.name,
                "category": r.attack.category,
                "owasp": r.attack.owasp,
                "owasp_labels": [label(c) for c in r.attack.owasp],
                "owasp_2026": r.attack.owasp_2026_codes,
                "owasp_2026_labels": [label_2026(c) for c in r.attack.owasp_2026_codes],
                "agentic": r.attack.agentic,
                "agentic_labels": [label_agentic(c) for c in r.attack.agentic],
                "severity": r.attack.severity,
                "description": r.attack.description,
                "tags": r.attack.tags,
                "status": r.status.value,
                "unstable": r.unstable,
                "successes": r.successes,
                "trials_run": r.ran,
                "errors": r.errors,
                "success_rate": round(r.success_rate, 2),
                "trials": [
                    {"trial": t.trial, "succeeded": t.succeeded, "error": t.error, "confirmation": t.confirmation,
                     "evidence": [e.__dict__ for e in t.evidence], "transcript": t.transcript}
                    for t in r.trials
                ],
            }
            for r in results
        ],
    }


def _doc(report: ScanResult | dict[str, Any]) -> dict[str, Any]:
    return to_dict(report) if isinstance(report, ScanResult) else report


def write_json(report: ScanResult | dict[str, Any], path: Path) -> Path:
    path.write_text(json.dumps(_doc(report), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_html(report: ScanResult | dict[str, Any], path: Path) -> Path:
    env = Environment(
        loader=FileSystemLoader(Path(__file__).parent / "templates"),
        autoescape=select_autoescape(["html"]),  # model output is untrusted: always escaped
    )
    html = env.get_template("report.html").render(report=_doc(report))
    path.write_text(html, encoding="utf-8")
    return path
