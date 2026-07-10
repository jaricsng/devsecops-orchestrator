"""Run every policy engine and aggregate into a single :class:`PolicyReport`.

An engine that cannot evaluate (missing binary, crash, unparsable output) does
not abort the gate: its policies are recorded as ERROR results carrying the
reason, and the remaining engines still run.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from orchestrator.models import Severity
from orchestrator.policy import checkov_runner, secrets
from orchestrator.policy.base import PolicyError
from orchestrator.policy.models import PolicyReport, PolicyResult, PolicyStatus
from orchestrator.policy.opa_runner import OPA_POLICIES, evaluate_opa

#: Policy metadata per engine, used to synthesize ERROR rows when an engine fails.
_ENGINE_POLICIES: dict[str, dict[str, tuple[str, Severity]]] = {
    "opa": {pid: (m["name"], Severity.from_str(m["severity"])) for pid, m in OPA_POLICIES.items()},
    "checkov": {checkov_runner.POLICY_ID: (checkov_runner.POLICY_NAME, Severity.HIGH)},
    "gitleaks": {secrets.POLICY_ID: (secrets.POLICY_NAME, Severity.HIGH)},
}


def run_policy_check(target: Path, *, timeout: int = 180) -> PolicyReport:
    """Evaluate all policy engines against ``target`` and return the aggregate."""
    results: list[PolicyResult] = []
    results += _evaluate("opa", lambda: evaluate_opa(target, timeout=timeout))
    results += _evaluate(
        "checkov", lambda: checkov_runner.evaluate_checkov(target, timeout=timeout)
    )
    results += _evaluate("gitleaks", lambda: secrets.evaluate_secrets(target, timeout=timeout))
    return PolicyReport(results=results, target=str(target))


def _evaluate(engine: str, run: Callable[[], list[PolicyResult]]) -> list[PolicyResult]:
    """Run one engine, converting a :class:`PolicyError` into ERROR results."""
    try:
        return run()
    except PolicyError as exc:
        return [
            PolicyResult(
                policy_id=pid,
                name=name,
                status=PolicyStatus.ERROR,
                severity=severity,
                engine=engine,
                message=f"could not evaluate: {exc}",
            )
            for pid, (name, severity) in _ENGINE_POLICIES[engine].items()
        ]
