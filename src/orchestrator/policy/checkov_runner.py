"""Evaluate the 'no root containers' policy with Checkov.

Checkov is Python-native (installed via the ``policy`` extra) and exposed as a
console script, so we invoke it as a subprocess for isolation. We scope it to the
Dockerfile framework and the single check ``CKV_DOCKER_3`` ("a user for the
container has been created") to keep the starter policy focused and fast.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from orchestrator.models import Severity
from orchestrator.policy.base import PolicyError, run_process
from orchestrator.policy.models import PolicyResult, PolicyStatus

CHECKOV_BINARY = "checkov"
ROOT_CONTAINER_CHECK = "CKV_DOCKER_3"
POLICY_ID = "no-root-containers"
POLICY_NAME = "No root containers"


def evaluate_checkov(target: Path, *, timeout: int = 180) -> list[PolicyResult]:
    """Run Checkov's non-root-user check and return per-resource results.

    With no Dockerfiles present the policy passes vacuously (one PASS result).
    """
    failed = _run_checkov(target, timeout)
    if not failed:
        return [
            PolicyResult(
                policy_id=POLICY_ID,
                name=POLICY_NAME,
                status=PolicyStatus.PASS,
                severity=Severity.HIGH,
                engine="checkov",
            )
        ]
    return [
        PolicyResult(
            policy_id=POLICY_ID,
            name=POLICY_NAME,
            status=PolicyStatus.FAIL,
            severity=Severity.HIGH,
            engine="checkov",
            resource=str(check.get("file_path") or check.get("resource") or "").lstrip("/") or None,
            message=str(check.get("check_name", "Container must run as a non-root user.")).strip(),
            remediation="Add a non-root `USER` instruction to the Dockerfile.",
        )
        for check in failed
    ]


def _run_checkov(target: Path, timeout: int) -> list[dict[str, Any]]:
    args = [
        CHECKOV_BINARY,
        "-d",
        str(target),
        "--framework",
        "dockerfile",
        "--check",
        ROOT_CONTAINER_CHECK,
        "-o",
        "json",
        "--compact",
        "--quiet",
    ]
    # Checkov exits 1 when a check fails; that is a normal result, not an error.
    stdout = run_process(args, timeout=timeout, ok_exit_codes=frozenset({0, 1}), engine="checkov")
    return _extract_failed_checks(stdout)


def _extract_failed_checks(stdout: str) -> list[dict[str, Any]]:
    text = stdout.strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"checkov: could not parse JSON output: {exc}") from exc

    # Checkov emits a single object for one framework, or a list across frameworks.
    reports = payload if isinstance(payload, list) else [payload]
    failed: list[dict[str, Any]] = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        checks = (report.get("results") or {}).get("failed_checks") or []
        failed.extend(c for c in checks if isinstance(c, dict))
    return failed
