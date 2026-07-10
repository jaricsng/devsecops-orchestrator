"""CLI tests for the policy-check gate and the policy Markdown renderer."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

import orchestrator.cli as cli
from orchestrator.models import Severity
from orchestrator.policy import render_policy_markdown
from orchestrator.policy.models import PolicyReport, PolicyResult, PolicyStatus

runner = CliRunner()


def _result(
    pid: str, status: PolicyStatus, severity: Severity, engine: str = "opa"
) -> PolicyResult:
    return PolicyResult(policy_id=pid, name=pid, status=status, severity=severity, engine=engine)


def _stub(report: PolicyReport, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "run_policy_check", lambda target, **k: report)


def test_policy_check_passes_exit_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub(
        PolicyReport(results=[_result("required-license", PolicyStatus.PASS, Severity.HIGH)]),
        monkeypatch,
    )
    result = runner.invoke(cli.app, ["policy-check", "."])
    assert result.exit_code == 0
    assert "PASS" in result.output


def test_policy_check_fails_on_violation(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub(
        PolicyReport(results=[_result("required-license", PolicyStatus.FAIL, Severity.HIGH)]),
        monkeypatch,
    )
    result = runner.invoke(cli.app, ["policy-check", "."])
    assert result.exit_code == 1
    assert "FAIL" in result.output


def test_policy_check_threshold_below_failure_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub(PolicyReport(results=[_result("x", PolicyStatus.FAIL, Severity.LOW)]), monkeypatch)
    # LOW failure with default MEDIUM threshold -> exit 0
    result = runner.invoke(cli.app, ["policy-check", "."])
    assert result.exit_code == 0
    # but --fail-on low gates it
    result = runner.invoke(cli.app, ["policy-check", ".", "--fail-on", "low"])
    assert result.exit_code == 1


def test_policy_check_strict_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub(PolicyReport(results=[_result("x", PolicyStatus.ERROR, Severity.HIGH)]), monkeypatch)
    assert runner.invoke(cli.app, ["policy-check", "."]).exit_code == 0
    assert runner.invoke(cli.app, ["policy-check", ".", "--strict"]).exit_code == 1


def test_policy_check_writes_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub(
        PolicyReport(results=[_result("required-license", PolicyStatus.PASS, Severity.HIGH)]),
        monkeypatch,
    )
    result = runner.invoke(cli.app, ["policy-check", ".", "-o", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / "policy-report.md").exists()


def test_render_policy_markdown() -> None:
    report = PolicyReport(
        target="repo",
        results=[
            _result("required-license", PolicyStatus.PASS, Severity.HIGH),
            _result("no-root-containers", PolicyStatus.FAIL, Severity.HIGH, engine="checkov"),
        ],
    )
    md = render_policy_markdown(report)
    assert "# Policy Check Report" in md
    assert "required-license" in md
    assert "no-root-containers" in md
    assert "**Failed:** 1" in md
