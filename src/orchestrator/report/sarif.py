"""Render a :class:`ScanReport` as SARIF 2.1.0 for GitHub code scanning upload.

Findings are grouped into one SARIF ``run`` per tool (each tool becomes a
driver), with a deduplicated ``rules`` table per run. Normalized severities map
onto SARIF ``level`` values.
"""

from __future__ import annotations

import json
from typing import Any

from orchestrator.models import Finding, ScanReport, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SEVERITY_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: ScanReport) -> dict[str, Any]:
    """Return a SARIF 2.1.0 log (as a dict) for ``report``."""
    by_tool: dict[str, list[Finding]] = {}
    # Preserve the order tools ran in, then any tool that only appears in findings.
    for tool in [*report.tools_run, *{f.tool for f in report.findings}]:
        by_tool.setdefault(tool, [])
    for f in report.findings:
        by_tool.setdefault(f.tool, []).append(f)

    runs = [_run_for_tool(tool, findings) for tool, findings in by_tool.items()]
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": runs}


def render_sarif_json(report: ScanReport, *, indent: int = 2) -> str:
    """Return the SARIF log serialized as a JSON string."""
    return json.dumps(render_sarif(report), indent=indent)


def _run_for_tool(tool: str, findings: list[Finding]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rule_index:
            rule_index[f.rule_id] = len(rule_index)
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.rule_id},
            }
        results.append(_result(f, rule_index[f.rule_id]))

    return {
        "tool": {
            "driver": {
                "name": tool,
                "informationUri": "https://github.com/jaricsng/devsecops-orchestrator",
                "rules": list(rules.values()),
            }
        },
        "results": results,
    }


def _result(finding: Finding, rule_index: int) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _SEVERITY_LEVEL[finding.severity],
        "message": {"text": finding.message or finding.rule_id},
        "properties": {"severity": finding.severity.value},
    }
    if finding.file is not None:
        region = {"startLine": finding.line} if finding.line is not None else None
        physical: dict[str, Any] = {"artifactLocation": {"uri": finding.file}}
        if region is not None:
            physical["region"] = region
        result["locations"] = [{"physicalLocation": physical}]
    return result
