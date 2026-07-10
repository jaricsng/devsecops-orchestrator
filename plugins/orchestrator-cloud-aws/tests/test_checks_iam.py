"""IAM wildcard-policy drift check, exercised against moto."""

from __future__ import annotations

import json

import boto3
from moto import mock_aws
from orchestrator.models import Severity

from orchestrator_cloud_aws.checks.iam import check_wildcard_policies

_ADMIN_WILDCARD = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
_SCOPED = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"}],
}


@mock_aws
def test_wildcard_policy_is_flagged() -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_policy(PolicyName="admin", PolicyDocument=json.dumps(_ADMIN_WILDCARD))

    findings = check_wildcard_policies(iam)
    assert len(findings) == 1
    assert findings[0].resource_type == "policy"
    assert findings[0].severity is Severity.HIGH
    assert findings[0].checkov_id == "CKV_AWS_1"


@mock_aws
def test_scoped_policy_not_flagged() -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_policy(PolicyName="scoped", PolicyDocument=json.dumps(_SCOPED))
    assert check_wildcard_policies(iam) == []


@mock_aws
def test_no_local_policies_no_findings() -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    assert check_wildcard_policies(iam) == []
