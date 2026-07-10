"""gitleaks scanner — secret detection.

Runs ``gitleaks dir <target>`` with JSON streamed to stdout. gitleaks exits 1
when leaks are found. Its JSON output is a flat array of leak records; it does
not assign severities, so detected secrets are reported as HIGH.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from orchestrator.models import Finding, Severity
from orchestrator.scanners.base import Scanner


class GitleaksScanner(Scanner):
    name = "gitleaks"
    ok_exit_codes = frozenset({0, 1})

    def build_args(self, target: Path) -> list[str]:
        # `dir` scans the filesystem (not just git history); report to stdout so
        # the base class can read it. Logs go to stderr and stay out of the JSON.
        return [
            self.binary,
            "dir",
            str(target),
            "--report-format",
            "json",
            "--report-path",
            "/dev/stdout",
            "--no-banner",
        ]

    def parse(self, payload: Any, target: Path) -> list[Finding]:
        if not isinstance(payload, list):
            return []
        findings: list[Finding] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("RuleID") or item.get("Rule") or "gitleaks")
            description = str(item.get("Description", "")).strip() or "Potential secret detected"
            findings.append(
                Finding(
                    tool=self.name,
                    severity=Severity.HIGH,
                    rule_id=rule_id,
                    message=description,
                    file=self._relativize(item.get("File"), target),
                    line=self._line_number(item.get("StartLine")),
                )
            )
        return findings
