"""Tests for the boto3 session/client helpers."""

from __future__ import annotations

from moto import mock_aws

from orchestrator_cloud_aws.aws import build_client, build_session, resolve_account


@mock_aws
def test_build_client_and_resolve_account() -> None:
    session = build_session(region="us-east-1")
    s3 = build_client("s3", session)
    assert s3.meta.service_model.service_name == "s3"
    # moto's STS returns a synthetic account id
    assert resolve_account(session) is not None


def test_resolve_account_returns_none_on_error(monkeypatch: object) -> None:
    class _BadSession:
        def client(self, _service: str) -> object:
            raise RuntimeError("no credentials")

    assert resolve_account(_BadSession()) is None  # type: ignore[arg-type]


@mock_aws
def test_build_client_builds_session_when_none() -> None:
    client = build_client("s3", region="us-east-1")
    assert client.meta.service_model.service_name == "s3"
