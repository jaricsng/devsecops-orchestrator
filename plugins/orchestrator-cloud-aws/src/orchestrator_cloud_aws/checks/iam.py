"""IAM drift check: customer-managed policies granting full admin wildcards.

Cross-references Checkov's IAM least-privilege checks (e.g. CKV_AWS_1): a live
policy that allows ``Action: *`` on ``Resource: *`` is admin-equivalent and is
drift from the least-privilege baseline the IaC is expected to encode.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from orchestrator.models import Severity

from orchestrator_cloud_aws.models import DriftFinding

CHECK_ID = "iam-wildcard-policy"
CHECKOV_ID = "CKV_AWS_1"  # IAM policy should not allow all actions on all resources


def check_wildcard_policies(iam: Any) -> list[DriftFinding]:
    """Return a drift finding for each admin-wildcard customer-managed policy."""
    findings: list[DriftFinding] = []
    for policy in _iter_local_policies(iam):
        document = _default_document(iam, policy)
        if not _grants_admin_wildcard(document):
            continue
        findings.append(
            DriftFinding(
                service="iam",
                resource_type="policy",
                resource_id=str(policy.get("Arn") or policy.get("PolicyName", "unknown")),
                check_id=CHECK_ID,
                checkov_id=CHECKOV_ID,
                severity=Severity.HIGH,
                expected="least-privilege (no Action:* on Resource:*)",
                actual="allows Action:* on Resource:*",
                message=(
                    f"IAM policy '{policy.get('PolicyName', '?')}' allows all actions on all "
                    "resources; the baseline expects least-privilege."
                ),
            )
        )
    return findings


def _iter_local_policies(iam: Any) -> list[dict[str, Any]]:
    """List all customer-managed (Local) policies, following pagination."""
    policies: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Scope": "Local"}
        if marker:
            kwargs["Marker"] = marker
        resp = iam.list_policies(**kwargs)
        policies.extend(resp.get("Policies", []))
        if not resp.get("IsTruncated"):
            break
        marker = resp.get("Marker")
    return policies


def _default_document(iam: Any, policy: dict[str, Any]) -> dict[str, Any]:
    version_id = policy.get("DefaultVersionId")
    resp = iam.get_policy_version(PolicyArn=policy["Arn"], VersionId=version_id)
    return _decode_document(resp["PolicyVersion"]["Document"])


def _decode_document(document: Any) -> dict[str, Any]:
    """IAM returns the policy document as a dict or URL-encoded JSON string."""
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        try:
            return dict(json.loads(urllib.parse.unquote(document)))
        except (ValueError, TypeError):
            return {}
    return {}


def _grants_admin_wildcard(document: dict[str, Any]) -> bool:
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        actions = _as_list(statement.get("Action"))
        resources = _as_list(statement.get("Resource"))
        if "*" in actions and "*" in resources:
            return True
    return False


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]
