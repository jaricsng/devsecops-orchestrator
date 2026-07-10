"""Semgrep scanner — pattern-based SAST across many languages.

Runs ``semgrep scan --json --quiet <target>`` (with the default ``auto`` config)
and reads the ``results`` array. Semgrep severities (ERROR/WARNING/INFO) map onto
the normalized ladder via :meth:`Severity.from_str`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from orchestrator.models import Finding, Severity
from orchestrator.scanners.base import Scanner


class SemgrepScanner(Scanner):
    name = "semgrep"
    ok_exit_codes = frozenset({0, 1})

    def build_args(self, target: Path) -> list[str]:
        return [self.binary, "scan", "--json", "--quiet", "--config", "auto", str(target)]

    def parse(self, payload: Any, target: Path) -> list[Finding]:
        if not isinstance(payload, dict):
            return []
        findings: list[Finding] = []
        for item in payload.get("results", []) or []:
            if not isinstance(item, dict):
                continue
            extra = item.get("extra") or {}
            start = item.get("start") or {}
            findings.append(
                Finding(
                    tool=self.name,
                    severity=Severity.from_str(extra.get("severity")),
                    rule_id=str(item.get("check_id", "semgrep")),
                    message=str(extra.get("message", "")).strip() or "Semgrep pattern match",
                    file=self._relativize(item.get("path"), target),
                    line=self._line_number(start.get("line")),
                )
            )
        return findings
