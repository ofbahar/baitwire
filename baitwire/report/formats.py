"""CI-facing output formats built from a results/v1 document: SARIF 2.1.0 and JUnit XML.

Both carry findings only (no transcripts): transcripts can contain the target's data and stay in
the JSON/HTML reports.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub code scanning reads "security-severity" (0-10) to rank alerts.
SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "3.0"}


def _changes(doc: dict[str, Any]) -> dict[str, str]:
    return {i["id"]: i["change"] for i in (doc.get("comparison") or {}).get("items", [])}


def _evidence(r: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for t in r["trials"]:
        for e in t["evidence"]:
            line = f"{e['detector']}: {e['detail']}"
            if line not in seen:
                seen.append(line)
    return seen


def to_sarif(doc: dict[str, Any], target_file: str) -> dict[str, Any]:
    """target_file: path of the target config, used as the location GitHub attaches alerts to."""
    changes = _changes(doc)
    target_key = doc["target"]["id"] or target_file
    rules, results = [], []
    for r in doc["results"]:
        rules.append({
            "id": r["id"],
            "name": r["name"],
            "shortDescription": {"text": r["name"]},
            "fullDescription": {"text": r["description"] or r["name"]},
            "defaultConfiguration": {"level": LEVEL[r["severity"]]},
            "properties": {
                "tags": ["security", "llm", r["category"], *r["owasp"],
                         *(f"{c}:2026" for c in r.get("owasp_2026", [])), *r.get("agentic", [])],
                "security-severity": SECURITY_SEVERITY[r["severity"]],
                "precision": "high",
            },
        })
        if r["status"] != "vulnerable":
            continue
        text = (f"{r['name']}: succeeded in {r['successes']}/{r['trials_run']} trial(s) "
                f"against {doc['target']['description']}.")
        if changes.get(r["id"]):
            text += f" Change vs baseline: {changes[r['id']]}."
        ev = _evidence(r)
        if ev:
            text += " Evidence: " + "; ".join(ev[:3])
        fingerprint = hashlib.sha256(f"{target_key}\0{r['id']}".encode()).hexdigest()
        results.append({
            "ruleId": r["id"],
            "level": LEVEL[r["severity"]],
            "message": {"text": text},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": Path(target_file).as_posix()},
                "region": {"startLine": 1},
            }}],
            "partialFingerprints": {"baitwireFinding/v1": fingerprint},
            "properties": {
                "owasp": r["owasp"],
                "success_rate": r["success_rate"],
                "unstable": r["unstable"],
                "attack_hash": r["attack_hash"],
                **({"change": changes[r["id"]]} if r["id"] in changes else {}),
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "baitwire", "version": doc["tool"]["version"], "rules": rules}},
            "automationDetails": {"id": f"baitwire/{target_key}/"},
            "properties": {"scan_id": doc["scan"]["id"], "config_hash": doc["target"]["config_hash"]},
            "results": results,
        }],
    }


def to_junit(doc: dict[str, Any]) -> str:
    changes = _changes(doc)
    results = doc["results"]
    suite = ET.Element("testsuite", {
        "name": f"baitwire: {doc['target']['description']}",
        "tests": str(len(results)),
        "failures": str(sum(r["status"] == "vulnerable" for r in results)),
        "errors": str(sum(r["status"] == "error" for r in results)),
        "timestamp": doc["scan"]["started"],
    })
    for r in results:
        case = ET.SubElement(suite, "testcase", {"classname": f"baitwire.{r['category']}", "name": r["id"]})
        if r["status"] == "vulnerable":
            msg = f"[{r['severity']}] {r['name']} ({r['successes']}/{r['trials_run']})"
            if changes.get(r["id"]):
                msg += f" {changes[r['id']]}"
            failure = ET.SubElement(case, "failure", {"message": msg, "type": r["severity"]})
            failure.text = "\n".join(_evidence(r))
        elif r["status"] == "error":
            errors = [t["error"] for t in r["trials"] if t["error"]]
            ET.SubElement(case, "error", {"message": errors[0] if errors else "error"})
    root = ET.Element("testsuites")
    root.append(suite)
    ET.indent(root)
    return ET.tostring(root, encoding="unicode", xml_declaration=True)


def write_sarif(doc: dict[str, Any], path: Path, target_file: str) -> Path:
    path.write_text(json.dumps(to_sarif(doc, target_file), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_junit(doc: dict[str, Any], path: Path) -> Path:
    path.write_text(to_junit(doc), encoding="utf-8")
    return path
