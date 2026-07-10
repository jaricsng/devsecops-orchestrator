"""The registered `cloud-check` command: reporting, gating, and error handling."""

from __future__ import annotations

from pathlib import Path

import boto3
import pytest
import typer
from botocore.exceptions import NoCredentialsError
from moto import mock_aws
from typer.testing import CliRunner

from orchestrator_cloud_aws import plugin

runner = CliRunner()


def _app() -> typer.Typer:
    app = typer.Typer()

    # A second command forces Typer into multi-command (subcommand) mode, matching
    # how `cloud-check` is invoked on the real core CLI alongside scan/report/etc.
    @app.command()
    def _placeholder() -> None:  # pragma: no cover - never invoked
        pass

    plugin.register(app)
    return app


def test_register_adds_cloud_check_command() -> None:
    result = runner.invoke(_app(), ["--help"])
    assert "cloud-check" in result.output


@mock_aws
def test_cloud_check_reports_and_gates(tmp_path: Path) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="pub")
    s3.put_bucket_acl(Bucket="pub", ACL="public-read")

    result = runner.invoke(
        _app(),
        ["cloud-check", "--region", "us-east-1", "--fail-on", "high", "-o", str(tmp_path)],
    )
    assert result.exit_code == 1
    assert "DRIFT" in result.output
    assert (tmp_path / "cloud-report.md").exists()


@mock_aws
def test_cloud_check_clean_account_exit_zero() -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="private")
    result = runner.invoke(_app(), ["cloud-check", "--region", "us-east-1"])
    assert result.exit_code == 0
    assert "Drift findings: 0" in result.output


def test_cloud_check_aws_error_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(**_kwargs: object) -> object:
        raise NoCredentialsError()

    monkeypatch.setattr(plugin, "run_cloud_check", boom)
    result = runner.invoke(_app(), ["cloud-check"])
    assert result.exit_code == 2
    assert "AWS error" in result.output
