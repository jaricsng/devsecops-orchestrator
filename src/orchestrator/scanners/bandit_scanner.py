"""Bandit scanner — Python source SAST.

Runs ``bandit -r <target> -f json`` and reads the ``results`` array. Bandit exits
1 when it reports issues, so that code is treated as success.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from orchestrator.models import Finding, Severity
from orchestrator.scanners.base import Scanner


class BanditScanner(Scanner):
    name = "bandit"
    ok_exit_codes = frozenset({0, 1})

    def build_args(self, target: Path) -> list[str]:
        return [self.binary, "-r", str(target), "-f", "json", "-q"]

    def parse(self, payload: Any, target: Path) -> list[Finding]:
        if not isinstance(payload, dict):
            return []
        findings: list[Finding] = []
        for item in payload.get("results", []):
            if not isinstance(item, dict):
                continue
            findings.append(
                Finding(
                    tool=self.name,
                    severity=Severity.from_str(item.get("issue_severity")),
                    rule_id=str(item.get("test_id") or item.get("test_name") or "bandit"),
                    message=str(item.get("issue_text", "")).strip(),
                    file=self._relativize(item.get("filename"), target),
                    line=self._line_number(item.get("line_number")),
                )
            )
        return findings
