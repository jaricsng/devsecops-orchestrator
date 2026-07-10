"""S3 public-bucket drift check, exercised against moto."""

from __future__ import annotations

import boto3
from moto import mock_aws
from orchestrator.models import Severity

from orchestrator_cloud_aws.checks.s3 import check_public_buckets


@mock_aws
def test_public_bucket_is_flagged() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="public-bucket")
    s3.put_bucket_acl(Bucket="public-bucket", ACL="public-read")

    findings = check_public_buckets(s3)
    assert len(findings) == 1
    assert findings[0].resource_id == "public-bucket"
    assert findings[0].severity is Severity.HIGH
    assert findings[0].checkov_id == "CKV_AWS_53"


@mock_aws
def test_private_bucket_not_flagged() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="private-bucket")
    assert check_public_buckets(s3) == []


@mock_aws
def test_public_access_block_neutralizes_public_acl() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="guarded")
    s3.put_bucket_acl(Bucket="guarded", ACL="public-read")
    s3.put_public_access_block(
        Bucket="guarded",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    assert check_public_buckets(s3) == []


@mock_aws
def test_no_buckets_no_findings() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    assert check_public_buckets(s3) == []
