"""Run all cloud drift checks and aggregate into a :class:`DriftReport`."""

from __future__ import annotations

import boto3

from orchestrator_cloud_aws.aws import build_session, resolve_account
from orchestrator_cloud_aws.checks import iam as iam_check
from orchestrator_cloud_aws.checks import s3 as s3_check
from orchestrator_cloud_aws.models import DriftReport


def run_cloud_check(*, profile: str | None = None, region: str | None = None) -> DriftReport:
    """Build a session from the environment/profile and evaluate drift."""
    session = build_session(profile=profile, region=region)
    return run_cloud_check_with_session(session, region=region)


def run_cloud_check_with_session(
    session: boto3.Session, *, region: str | None = None
) -> DriftReport:
    """Evaluate drift using a caller-provided session (moto-friendly for tests)."""
    findings = []
    checks_run: list[str] = []

    findings += s3_check.check_public_buckets(session.client("s3"))
    checks_run.append(s3_check.CHECK_ID)

    findings += iam_check.check_wildcard_policies(session.client("iam"))
    checks_run.append(iam_check.CHECK_ID)

    return DriftReport(
        findings=findings,
        account=resolve_account(session),
        region=region or session.region_name,
        checks_run=checks_run,
    )
