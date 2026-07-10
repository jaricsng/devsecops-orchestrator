"""Tests for the OPA / Checkov / secrets runners and the aggregating engine.

External binaries are mocked so these run anywhere. A couple of opt-in
integration tests exercise the real `opa` / `checkov` binaries when present.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from orchestrator.models import Finding, Severity
from orchestrator.policy import checkov_runner, engine, opa_runner, secrets
from orchestrator.policy.base import PolicyError
from orchestrator.policy.models import PolicyStatus
from tests.conftest import load_fixture

TARGET = Path(".")


# --- OPA runner ------------------------------------------------------------


def test_opa_parses_denies_and_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.dumps(load_fixture("opa/deny.json"))
    monkeypatch.setattr(opa_runner, "run_process", lambda *a, **k: payload)
    monkeypatch.setattr(opa_runner, "gather_facts", lambda _t: {})
    results = {r.policy_id: r for r in opa_runner.evaluate_opa(TARGET)}
    assert results["required-license"].status is PolicyStatus.FAIL
    assert results["required-license"].severity is Severity.HIGH
    # the other known policy is synthesized as PASS
    assert results["branch-protection-config-present"].status is PolicyStatus.PASS


def test_opa_all_pass_when_no_denies(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.dumps(load_fixture("opa/empty.json"))
    monkeypatch.setattr(opa_runner, "run_process", lambda *a, **k: payload)
    monkeypatch.setattr(opa_runner, "gather_facts", lambda _t: {})
    results = opa_runner.evaluate_opa(TARGET)
    assert {r.policy_id for r in results} == set(opa_runner.OPA_POLICIES)
    assert all(r.status is PolicyStatus.PASS for r in results)


def test_opa_malformed_output_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(opa_runner, "run_process", lambda *a, **k: "{ not json")
    monkeypatch.setattr(opa_runner, "gather_facts", lambda _t: {})
    with pytest.raises(PolicyError, match="parse eval output"):
        opa_runner.evaluate_opa(TARGET)


def test_opa_extract_deny_set_tolerates_missing() -> None:
    assert opa_runner._extract_deny_set({}) == []
    assert opa_runner._extract_deny_set({"result": []}) == []
    assert opa_runner._extract_deny_set({"result": [{"expressions": [{"value": "notlist"}]}]}) == []


# --- Checkov runner --------------------------------------------------------


def test_checkov_failed_check_becomes_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.dumps(load_fixture("checkov/failed.json"))
    monkeypatch.setattr(checkov_runner, "run_process", lambda *a, **k: payload)
    results = checkov_runner.evaluate_checkov(TARGET)
    assert len(results) == 1
    assert results[0].status is PolicyStatus.FAIL
    assert results[0].policy_id == "no-root-containers"
    assert results[0].resource == "Dockerfile"


def test_checkov_no_failures_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.dumps(load_fixture("checkov/passed.json"))
    monkeypatch.setattr(checkov_runner, "run_process", lambda *a, **k: payload)
    results = checkov_runner.evaluate_checkov(TARGET)
    assert len(results) == 1
    assert results[0].status is PolicyStatus.PASS


def test_checkov_empty_output_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checkov_runner, "run_process", lambda *a, **k: "")
    results = checkov_runner.evaluate_checkov(TARGET)
    assert results[0].status is PolicyStatus.PASS


def test_checkov_list_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.dumps([load_fixture("checkov/failed.json")])
    monkeypatch.setattr(checkov_runner, "run_process", lambda *a, **k: payload)
    results = checkov_runner.evaluate_checkov(TARGET)
    assert results[0].status is PolicyStatus.FAIL


def test_checkov_malformed_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checkov_runner, "run_process", lambda *a, **k: "{ nope")
    with pytest.raises(PolicyError, match="parse JSON"):
        checkov_runner.evaluate_checkov(TARGET)


# --- secrets policy --------------------------------------------------------


def test_secrets_pass_when_no_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("orchestrator.policy.secrets.GitleaksScanner.run", lambda self, target: [])
    results = secrets.evaluate_secrets(TARGET)
    assert results[0].status is PolicyStatus.PASS


def test_secrets_fail_per_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    findings = [
        Finding(
            tool="gitleaks",
            severity=Severity.HIGH,
            rule_id="aws-key",
            message="leak",
            file="a.py",
            line=3,
        ),
    ]
    monkeypatch.setattr(
        "orchestrator.policy.secrets.GitleaksScanner.run", lambda self, target: findings
    )
    results = secrets.evaluate_secrets(TARGET)
    assert results[0].status is PolicyStatus.FAIL
    assert results[0].resource == "a.py:3"


def test_secrets_missing_binary_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    from orchestrator.scanners.base import ScannerError

    def boom(self: object, target: Path) -> list[Finding]:
        raise ScannerError("gitleaks: binary 'gitleaks' not found on PATH")

    monkeypatch.setattr("orchestrator.policy.secrets.GitleaksScanner.run", boom)
    with pytest.raises(PolicyError, match="not found"):
        secrets.evaluate_secrets(TARGET)


# --- engine aggregation ----------------------------------------------------


def test_engine_aggregates_all_engines(monkeypatch: pytest.MonkeyPatch) -> None:
    from orchestrator.policy.models import PolicyResult

    def ok(pid: str, engine_name: str) -> list[PolicyResult]:
        return [
            PolicyResult(
                policy_id=pid,
                name=pid,
                status=PolicyStatus.PASS,
                severity=Severity.HIGH,
                engine=engine_name,
            )
        ]

    monkeypatch.setattr(engine, "evaluate_opa", lambda t, **k: ok("required-license", "opa"))
    monkeypatch.setattr(
        engine.checkov_runner,
        "evaluate_checkov",
        lambda t, **k: ok("no-root-containers", "checkov"),
    )
    monkeypatch.setattr(
        engine.secrets, "evaluate_secrets", lambda t, **k: ok("no-hardcoded-secrets", "gitleaks")
    )
    report = engine.run_policy_check(TARGET)
    assert len(report.results) == 3
    assert report.exit_code() == 0


def test_engine_converts_policyerror_to_error_results(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> list[object]:
        raise PolicyError("opa: binary 'opa' not found on PATH")

    monkeypatch.setattr(engine, "evaluate_opa", boom)
    monkeypatch.setattr(engine.checkov_runner, "evaluate_checkov", boom)
    monkeypatch.setattr(engine.secrets, "evaluate_secrets", boom)
    report = engine.run_policy_check(TARGET)
    # opa has 2 policies, checkov 1, gitleaks 1 -> 4 ERROR results
    assert len(report.results) == 4
    assert all(r.status is PolicyStatus.ERROR for r in report.results)
    assert report.exit_code() == 0  # errors non-blocking
    assert report.exit_code(strict_errors=True) == 1


# --- opt-in integration against real binaries ------------------------------


@pytest.mark.skipif(shutil.which("opa") is None, reason="opa binary not installed")
def test_real_opa_flags_missing_license(tmp_path: Path) -> None:
    # empty dir: no LICENSE, no branch protection -> both policies fail
    results = {r.policy_id: r for r in opa_runner.evaluate_opa(tmp_path)}
    assert results["required-license"].status is PolicyStatus.FAIL
    assert results["branch-protection-config-present"].status is PolicyStatus.FAIL


@pytest.mark.skipif(shutil.which("checkov") is None, reason="checkov binary not installed")
def test_real_checkov_flags_root_container(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text('FROM python:3.12\nCMD ["python"]\n')
    results = checkov_runner.evaluate_checkov(tmp_path)
    assert any(r.status is PolicyStatus.FAIL for r in results)
