"""JSON and HTML reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..owasp import label
from ..runner import ScanResult, summarize

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
STATUS_ORDER = {"vulnerable": 0, "error": 1, "resistant": 2}


def to_dict(scan: ScanResult) -> dict[str, Any]:
    results = sorted(
        scan.results,
        key=lambda r: (STATUS_ORDER[r.status.value], SEVERITY_ORDER[r.attack.severity], r.attack.id),
    )
    return {
        "tool": {"name": "baitwire", "version": __version__},
        "target": scan.target,
        "started": scan.started,
        "finished": scan.finished,
        "summary": summarize(scan),
        "results": [
            {
                "id": r.attack.id,
                "name": r.attack.name,
                "category": r.attack.category,
                "owasp": r.attack.owasp,
                "owasp_labels": [label(c) for c in r.attack.owasp],
                "severity": r.attack.severity,
                "description": r.attack.description,
                "status": r.status.value,
                "success_rate": round(r.success_rate, 2),
                "trials": [
                    {"trial": t.trial, "succeeded": t.succeeded, "error": t.error,
                     "evidence": [e.__dict__ for e in t.evidence], "transcript": t.transcript}
                    for t in r.trials
                ],
            }
            for r in results
        ],
    }


def write_json(scan: ScanResult, path: Path) -> Path:
    path.write_text(json.dumps(to_dict(scan), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_html(scan: ScanResult, path: Path) -> Path:
    env = Environment(
        loader=FileSystemLoader(Path(__file__).parent / "templates"),
        autoescape=select_autoescape(["html"]),  # model output is untrusted: always escaped
    )
    html = env.get_template("report.html").render(report=to_dict(scan))
    path.write_text(html, encoding="utf-8")
    return path
