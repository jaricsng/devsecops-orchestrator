"""Phase 1 smoke tests for the stubbed CLI surface."""

from __future__ import annotations

from typer.testing import CliRunner

from orchestrator import __version__
from orchestrator.cli import app

runner = CliRunner()


def test_root_help_lists_subcommands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("scan", "report", "policy-check"):
        assert command in result.stdout


def test_version_flag() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_scan_stub_runs_against_current_dir() -> None:
    result = runner.invoke(app, ["scan", "."])
    assert result.exit_code == 0
    assert "scan" in result.stdout.lower()


def test_report_stub_defaults_to_markdown() -> None:
    result = runner.invoke(app, ["report"])
    assert result.exit_code == 0
    assert "markdown" in result.stdout.lower()


def test_policy_check_stub_runs_against_current_dir() -> None:
    result = runner.invoke(app, ["policy-check", "."])
    assert result.exit_code == 0
    assert "policy-check" in result.stdout.lower()


def test_scan_rejects_missing_path() -> None:
    result = runner.invoke(app, ["scan", "definitely-not-a-real-path-xyz"])
    assert result.exit_code != 0
