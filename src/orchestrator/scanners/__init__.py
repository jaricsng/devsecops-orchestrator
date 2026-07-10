"""Scanner wrappers and the aggregation entrypoint.

Each module wraps one external tool. :func:`run_scanners` executes a set of them
against a target and folds their normalized findings into a single
:class:`~orchestrator.models.ScanReport`, recording which tools ran and which
could not (missing binary, crash, unparsable output) without aborting the batch.
"""

from __future__ import annotations

from pathlib import Path

from orchestrator.models import ScanReport
from orchestrator.scanners.bandit_scanner import BanditScanner
from orchestrator.scanners.base import Scanner, ScannerError
from orchestrator.scanners.gitleaks_scanner import GitleaksScanner
from orchestrator.scanners.pip_audit_scanner import PipAuditScanner
from orchestrator.scanners.semgrep_scanner import SemgrepScanner
from orchestrator.scanners.trivy_scanner import TrivyScanner

#: Default scanner set, in a stable, reportable order.
ALL_SCANNERS: tuple[type[Scanner], ...] = (
    BanditScanner,
    PipAuditScanner,
    GitleaksScanner,
    TrivyScanner,
    SemgrepScanner,
)

__all__ = [
    "ALL_SCANNERS",
    "BanditScanner",
    "GitleaksScanner",
    "PipAuditScanner",
    "Scanner",
    "ScannerError",
    "SemgrepScanner",
    "TrivyScanner",
    "run_scanners",
    "run_scanners_instances",
]


def run_scanners(
    target: Path,
    scanners: tuple[type[Scanner], ...] = ALL_SCANNERS,
    *,
    timeout: int = 300,
) -> ScanReport:
    """Instantiate and run ``scanners`` against ``target``, returning a report."""
    return run_scanners_instances([cls(timeout=timeout) for cls in scanners], target)


def run_scanners_instances(scanners: list[Scanner], target: Path) -> ScanReport:
    """Run pre-built scanner instances and aggregate their findings.

    A scanner that raises :class:`ScannerError` is recorded under
    ``tools_failed``; every other scanner still runs.
    """
    report = ScanReport(target=str(target))
    for scanner in scanners:
        try:
            report.findings.extend(scanner.run(target))
            report.tools_run.append(scanner.name)
        except ScannerError:
            report.tools_failed.append(scanner.name)
    return report
