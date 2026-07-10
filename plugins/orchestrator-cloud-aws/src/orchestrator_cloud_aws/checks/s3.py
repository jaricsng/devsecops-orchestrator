"""S3 drift check: buckets that are publicly accessible in live AWS.

Cross-references Checkov's S3 public-access controls (e.g. CKV_AWS_53/54/56): the
IaC is expected to keep buckets private, so a bucket that is public in the live
account is drift. A public-access block that ignores/blocks ACLs neutralizes
public ACL grants, so we treat such buckets as private.
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError
from orchestrator.models import Severity

from orchestrator_cloud_aws.models import DriftFinding

CHECK_ID = "s3-bucket-public"
CHECKOV_ID = "CKV_AWS_53"  # S3 bucket public ACL/access controls

_PUBLIC_GROUP_URIS = frozenset(
    {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
)


def check_public_buckets(s3: Any) -> list[DriftFinding]:
    """Return a drift finding for each publicly accessible bucket."""
    findings: list[DriftFinding] = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket.get("Name")
        if not name or not _bucket_is_public(s3, name):
            continue
        findings.append(
            DriftFinding(
                service="s3",
                resource_type="bucket",
                resource_id=name,
                check_id=CHECK_ID,
                checkov_id=CHECKOV_ID,
                severity=Severity.HIGH,
                expected="private (no public ACL grants)",
                actual="publicly accessible via ACL",
                message=(
                    f"S3 bucket '{name}' grants access to a public group, "
                    "but the IaC/policy baseline expects it to be private."
                ),
            )
        )
    return findings


def _bucket_is_public(s3: Any, name: str) -> bool:
    if _public_access_block_neutralizes_acls(s3, name):
        return False
    return _acl_is_public(s3, name)


def _public_access_block_neutralizes_acls(s3: Any, name: str) -> bool:
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
    except ClientError:
        return False
    return bool(cfg.get("BlockPublicAcls") and cfg.get("IgnorePublicAcls"))


def _acl_is_public(s3: Any, name: str) -> bool:
    try:
        acl = s3.get_bucket_acl(Bucket=name)
    except ClientError:
        return False
    for grant in acl.get("Grants", []):
        uri = grant.get("Grantee", {}).get("URI")
        if uri in _PUBLIC_GROUP_URIS:
            return True
    return False
