"""Evaluate the bundled Rego policies with ``opa eval``.

The repo facts document (see :mod:`orchestrator.policy.facts`) is passed as OPA
input on stdin; the ``data.orchestrator.policy.deny`` set is queried. Each object
in that set becomes a failing :class:`PolicyResult`; every known policy id that
is *absent* from the set is reported as passing.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from orchestrator.models import Severity
from orchestrator.policy.base import PolicyError, run_process
from orchestrator.policy.facts import gather_facts
from orchestrator.policy.models import PolicyResult, PolicyStatus

OPA_BINARY = "opa"
REGO_DIR = Path(__file__).resolve().parent / "rego"
DENY_QUERY = "data.orchestrator.policy.deny"

#: Every policy id the Rego bundle can emit, with display metadata for PASS rows.
OPA_POLICIES: dict[str, dict[str, str]] = {
    "required-license": {"name": "Required LICENSE file", "severity": "high"},
    "branch-protection-config-present": {
        "name": "Branch protection declared as code",
        "severity": "medium",
    },
}


def evaluate_opa(
    target: Path, *, rego_dir: Path = REGO_DIR, timeout: int = 120
) -> list[PolicyResult]:
    """Run the Rego bundle against ``target`` and return per-policy results."""
    facts = gather_facts(target)
    denies = _run_opa(facts, rego_dir, timeout)

    failed_ids = set()
    results: list[PolicyResult] = []
    for deny in denies:
        pid = str(deny.get("policy_id", "unknown"))
        failed_ids.add(pid)
        results.append(
            PolicyResult(
                policy_id=pid,
                name=str(deny.get("name", pid)),
                status=PolicyStatus.FAIL,
                severity=Severity.from_str(deny.get("severity")),
                engine="opa",
                resource=deny.get("resource"),
                message=str(deny.get("message", "")).strip(),
                remediation=deny.get("remediation"),
            )
        )

    for pid, meta in OPA_POLICIES.items():
        if pid not in failed_ids:
            results.append(
                PolicyResult(
                    policy_id=pid,
                    name=meta["name"],
                    status=PolicyStatus.PASS,
                    severity=Severity.from_str(meta["severity"]),
                    engine="opa",
                )
            )
    return results


def _run_opa(facts: dict[str, Any], rego_dir: Path, timeout: int) -> list[dict[str, Any]]:
    args = [
        OPA_BINARY,
        "eval",
        "--format",
        "json",
        "--stdin-input",
        "-d",
        str(rego_dir),
        DENY_QUERY,
    ]
    stdout = run_process(args, stdin=json.dumps(facts), timeout=timeout, engine="opa")
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"opa: could not parse eval output: {exc}") from exc
    return _extract_deny_set(payload)


def _extract_deny_set(payload: Any) -> list[dict[str, Any]]:
    """Pull the deny set out of OPA's nested eval result, tolerating no-result."""
    try:
        value = payload["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError, TypeError):
        return []
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]
