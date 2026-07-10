"""The 'no hardcoded secrets' policy, backed by the gitleaks scanner.

This reuses the Phase 2 :class:`GitleaksScanner` rather than reimplementing
secret detection: any secret it surfaces is a policy failure.
"""

from __future__ import annotations

from pathlib import Path

from orchestrator.models import Severity
from orchestrator.policy.base import PolicyError
from orchestrator.policy.models import PolicyResult, PolicyStatus
from orchestrator.scanners import GitleaksScanner
from orchestrator.scanners.base import ScannerError

POLICY_ID = "no-hardcoded-secrets"
POLICY_NAME = "No hardcoded secrets"


def evaluate_secrets(target: Path, *, timeout: int = 180) -> list[PolicyResult]:
    """Fail the policy for every secret gitleaks detects under ``target``."""
    scanner = GitleaksScanner(timeout=timeout)
    try:
        findings = scanner.run(target)
    except ScannerError as exc:  # missing binary / crash / bad output
        raise PolicyError(str(exc)) from exc

    if not findings:
        return [
            PolicyResult(
                policy_id=POLICY_ID,
                name=POLICY_NAME,
                status=PolicyStatus.PASS,
                severity=Severity.HIGH,
                engine="gitleaks",
            )
        ]
    return [
        PolicyResult(
            policy_id=POLICY_ID,
            name=POLICY_NAME,
            status=PolicyStatus.FAIL,
            severity=Severity.HIGH,
            engine="gitleaks",
            resource=f.location if f.file else None,
            message=f"{f.rule_id}: {f.message}",
            remediation="Remove the secret and rotate it; store secrets in a secret manager.",
        )
        for f in findings
    ]
