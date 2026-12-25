"""Output formatters (text, json, markdown, sarif 2.1.0) for remmap-triage-pack."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from . import __version__
from .checklists import SAFETY_STATEMENT
from .rules import Finding, RULES, SEVERITY_ORDER

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}
BT = chr(96)


def count_severities(findings: List[Finding]) -> Dict[str, int]:
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def compute_exit_code(findings: List[Finding], fail_on: str) -> int:
    if fail_on in ("none", "never"):
        return 0
    threshold = SEVERITY_ORDER.get(fail_on, 3)
    for f in findings:
        if SEVERITY_ORDER.get(f.severity, 0) >= threshold:
            return 1
    return 0


def format_text(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    counts = count_severities(findings)
    lines: List[str] = []
    if not findings:
        lines.append(
            f"remmap-triage-pack {__version__}: 0 findings across {result['artifacts_scanned']} artifact(s) "
            f"(IOCs loaded: {result['iocs_loaded']})."
        )
        return "\n".join(lines) + "\n"

    for f in findings:
        sev = f.severity.upper().ljust(7)
        lines.append(f"[{sev}] {f.rule_id} ({f.platform}) {f.artifact}:{f.line}")
        lines.append(f"  {f.message}")
        if f.evidence:
            lines.append(f"  evidence: {f.evidence}")
        if f.handoff_note:
            lines.append(f"  handoff: {f.handoff_note}")
    lines.append("")
    lines.append(
        f"Summary: {len(findings)} finding(s) "
        f"({counts['error']} error, {counts['warning']} warning, {counts['info']} info) "
        f"across {result['artifacts_scanned']} artifact(s), {result['iocs_loaded']} IOC(s) loaded."
    )
    return "\n".join(lines) + "\n"


def format_json(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    payload = {
        "tool": "remmap-triage-pack",
        "version": __version__,
        "safety_scope": SAFETY_STATEMENT,
        "snapshot": result["snapshot"],
        "artifacts_scanned": result["artifacts_scanned"],
        "iocs_loaded": result["iocs_loaded"],
        "summary": count_severities(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    counts = count_severities(findings)
    lines = [
        f"# remmap-triage-pack Report (v{__version__})",
        "",
        f"> {SAFETY_STATEMENT}",
        "",
        f"- **Snapshot:** {BT}{result['snapshot']}{BT}",
        f"- **Artifacts scanned:** {result['artifacts_scanned']}",
        f"- **IOCs loaded:** {result['iocs_loaded']}",
        f"- **Findings:** {len(findings)} ({counts['error']} error, {counts['warning']} warning, {counts['info']} info)",
        "",
    ]
    if not findings:
        lines.append("No triage indicators detected in snapshot.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | Artifact | Message |")
    lines.append("|---|---|---|---|")
    for f in findings:
        msg = f.message.replace("|", "\\|")
        loc = f"{BT}{f.artifact}:{f.line}{BT}"
        rid = f"{BT}{f.rule_id}{BT}"
        lines.append(f"| **{f.severity.upper()}** | {rid} | {loc} | {msg} |")
    return "\n".join(lines) + "\n"


def format_sarif(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    sarif_rules = [
        {
            "id": r.id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.handoff_note},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(r.severity, "warning")},
            "properties": {"category": r.category, "platform": r.platform},
        }
        for r in RULES.values()
    ]
    sarif_results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.artifact.replace("\\", "/")},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint()},
        }
        for f in findings
    ]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-triage-pack",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-triage-pack",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


def render_report(result: Dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return format_json(result)
    if fmt == "markdown":
        return format_markdown(result)
    if fmt == "sarif":
        return format_sarif(result)
    return format_text(result)
