"""End-to-end engine test: run all checks against a moto-backed account."""

from __future__ import annotations

import json

import boto3
from moto import mock_aws
from orchestrator.models import Severity

from orchestrator_cloud_aws.engine import run_cloud_check_with_session

_ADMIN_WILDCARD = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


@mock_aws
def test_run_cloud_check_detects_mixed_drift() -> None:
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="pub")
    s3.put_bucket_acl(Bucket="pub", ACL="public-read")
    session.client("iam").create_policy(
        PolicyName="admin", PolicyDocument=json.dumps(_ADMIN_WILDCARD)
    )

    report = run_cloud_check_with_session(session, region="us-east-1")
    assert report.total == 2
    assert set(report.checks_run) == {"s3-bucket-public", "iam-wildcard-policy"}
    assert report.region == "us-east-1"
    assert report.exit_code(Severity.HIGH) == 1
    assert report.counts_by_severity[Severity.HIGH] == 2


@mock_aws
def test_clean_account_has_no_drift() -> None:
    session = boto3.Session(region_name="us-east-1")
    session.client("s3").create_bucket(Bucket="private")
    report = run_cloud_check_with_session(session)
    assert report.total == 0
    assert report.exit_code() == 0
    # account id resolves via moto's STS
    assert report.account is not None
