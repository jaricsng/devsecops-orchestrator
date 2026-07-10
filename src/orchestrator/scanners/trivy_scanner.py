"""Trivy scanner — filesystem vulnerability, misconfiguration, and secret scan.

Runs ``trivy fs --format json --quiet <target>`` and walks each entry in
``Results``, pulling from the ``Vulnerabilities``, ``Misconfigurations``, and
``Secrets`` arrays that Trivy may populate.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from orchestrator.models import Finding, Severity
from orchestrator.scanners.base import Scanner


class TrivyScanner(Scanner):
    name = "trivy"

    def build_args(self, target: Path) -> list[str]:
        return [self.binary, "fs", "--format", "json", "--quiet", str(target)]

    def parse(self, payload: Any, target: Path) -> list[Finding]:
        if not isinstance(payload, dict):
            return []
        findings: list[Finding] = []
        for result in payload.get("Results", []) or []:
            if not isinstance(result, dict):
                continue
            file = self._relativize(result.get("Target"), target)
            findings.extend(self._vulns(result.get("Vulnerabilities"), file))
            findings.extend(self._misconfigs(result.get("Misconfigurations"), file))
            findings.extend(self._secrets(result.get("Secrets"), file))
        return findings

    def _vulns(self, items: Any, file: str | None) -> list[Finding]:
        out: list[Finding] = []
        for v in items or []:
            if not isinstance(v, dict):
                continue
            vuln_id = str(v.get("VulnerabilityID", "TRIVY-VULN"))
            pkg = str(v.get("PkgName", "")).strip()
            title = str(v.get("Title") or v.get("Description") or "").strip()
            prefix = f"{pkg}: " if pkg else ""
            out.append(
                Finding(
                    tool=self.name,
                    severity=Severity.from_str(v.get("Severity")),
                    rule_id=vuln_id,
                    message=f"{prefix}{title}".strip() or vuln_id,
                    file=file,
                    line=None,
                )
            )
        return out

    def _misconfigs(self, items: Any, file: str | None) -> list[Finding]:
        out: list[Finding] = []
        for m in items or []:
            if not isinstance(m, dict):
                continue
            out.append(
                Finding(
                    tool=self.name,
                    severity=Severity.from_str(m.get("Severity")),
                    rule_id=str(m.get("ID", "TRIVY-MISCONF")),
                    message=str(m.get("Title") or m.get("Message") or "").strip()
                    or "Misconfiguration detected",
                    file=file,
                    line=self._line_number((m.get("CauseMetadata") or {}).get("StartLine")),
                )
            )
        return out

    def _secrets(self, items: Any, file: str | None) -> list[Finding]:
        out: list[Finding] = []
        for s in items or []:
            if not isinstance(s, dict):
                continue
            out.append(
                Finding(
                    tool=self.name,
                    severity=Severity.from_str(s.get("Severity"), default=Severity.HIGH),
                    rule_id=str(s.get("RuleID", "TRIVY-SECRET")),
                    message=str(s.get("Title", "")).strip() or "Secret detected",
                    file=file,
                    line=self._line_number(s.get("StartLine")),
                )
            )
        return out
