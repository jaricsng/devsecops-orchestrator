"""pip-audit scanner — known-vulnerability audit of Python dependencies.

Runs ``pip-audit -f json`` against the environment/requirements resolved at
``target``. Handles both the legacy top-level list output and the newer
``{"dependencies": [...]}`` shape. Dependency vulnerabilities are not tied to a
source line, so findings carry the package identity in the message instead.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from orchestrator.models import Finding, Severity
from orchestrator.scanners.base import Scanner


class PipAuditScanner(Scanner):
    name = "pip-audit"
    binary = "pip-audit"
    ok_exit_codes = frozenset({0, 1})

    def build_args(self, target: Path) -> list[str]:
        requirements = _requirements_file(target)
        args = [self.binary, "-f", "json", "--progress-spinner", "off"]
        if requirements is not None:
            args += ["-r", str(requirements)]
        return args

    def parse(self, payload: Any, target: Path) -> list[Finding]:
        dependencies = _dependencies(payload)
        findings: list[Finding] = []
        for dep in dependencies:
            if not isinstance(dep, dict):
                continue
            name = str(dep.get("name", "unknown"))
            version = str(dep.get("version", "?"))
            for vuln in dep.get("vulns", []) or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id", "PYSEC-UNKNOWN"))
                fixes = ", ".join(str(v) for v in (vuln.get("fix_versions") or [])) or "none"
                description = str(vuln.get("description", "")).strip()
                findings.append(
                    Finding(
                        tool=self.name,
                        # pip-audit rarely emits a severity; treat advisories as HIGH.
                        severity=Severity.from_str(vuln.get("severity"), default=Severity.HIGH),
                        rule_id=vuln_id,
                        message=(
                            f"{name} {version} is affected by {vuln_id} "
                            f"(fixed in: {fixes}). {description}"
                        ).strip(),
                        file=None,
                        line=None,
                    )
                )
        return findings


def _dependencies(payload: Any) -> list[Any]:
    """Return the dependency list across pip-audit's output shape variants."""
    if isinstance(payload, dict):
        deps = payload.get("dependencies", [])
        return deps if isinstance(deps, list) else []
    if isinstance(payload, list):
        return payload
    return []


def _requirements_file(target: Path) -> Path | None:
    """Locate a requirements file under ``target`` so audits work on directories."""
    if target.is_file():
        return target
    candidate = target / "requirements.txt"
    return candidate if candidate.exists() else None
