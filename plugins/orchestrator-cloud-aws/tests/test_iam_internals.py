"""Direct tests for IAM parsing internals.

moto returns policy documents as dicts, but real IAM returns them URL-encoded
JSON strings — so we cover that path explicitly here.
"""

from __future__ import annotations

import json
import urllib.parse

from orchestrator_cloud_aws.checks.iam import (
    _as_list,
    _decode_document,
    _grants_admin_wildcard,
)

_WILDCARD = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


def test_decode_document_from_urlencoded_string() -> None:
    encoded = urllib.parse.quote(json.dumps(_WILDCARD))
    assert _decode_document(encoded) == _WILDCARD


def test_decode_document_from_dict() -> None:
    assert _decode_document(_WILDCARD) == _WILDCARD


def test_decode_document_bad_input() -> None:
    assert _decode_document("%%%not-json") == {}
    assert _decode_document(123) == {}


def test_grants_admin_wildcard_single_statement_dict() -> None:
    doc = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
    assert _grants_admin_wildcard(doc) is True


def test_grants_admin_wildcard_requires_both_wildcards() -> None:
    only_action = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:x"}]}
    assert _grants_admin_wildcard(only_action) is False
    deny = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    assert _grants_admin_wildcard(deny) is False


def test_as_list() -> None:
    assert _as_list(None) == []
    assert _as_list("x") == ["x"]
    assert _as_list(["a", "b"]) == ["a", "b"]
