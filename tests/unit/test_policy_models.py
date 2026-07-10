"""Unit tests for policy models and repo-fact gathering."""

from __future__ import annotations

from pathlib import Path

from orchestrator.models import Severity
from orchestrator.policy.facts import (
    find_branch_protection_config,
    find_license,
    gather_facts,
)
from orchestrator.policy.models import PolicyReport, PolicyResult, PolicyStatus


def _result(status: PolicyStatus, severity: Severity, pid: str = "p") -> PolicyResult:
    return PolicyResult(policy_id=pid, name=pid, status=status, severity=severity)


def test_report_partitions_results() -> None:
    report = PolicyReport(
        results=[
            _result(PolicyStatus.PASS, Severity.LOW, "a"),
            _result(PolicyStatus.FAIL, Severity.HIGH, "b"),
            _result(PolicyStatus.ERROR, Severity.MEDIUM, "c"),
        ]
    )
    assert [r.policy_id for r in report.passed] == ["a"]
    assert [r.policy_id for r in report.failures] == ["b"]
    assert [r.policy_id for r in report.errors] == ["c"]


def test_exit_code_threshold() -> None:
    report = PolicyReport(results=[_result(PolicyStatus.FAIL, Severity.LOW)])
    # A LOW failure does not trip a MEDIUM threshold.
    assert report.exit_code(Severity.MEDIUM) == 0
    assert report.exit_code(Severity.LOW) == 1


def test_exit_code_blocking_high_failure() -> None:
    report = PolicyReport(results=[_result(PolicyStatus.FAIL, Severity.HIGH)])
    assert report.exit_code(Severity.MEDIUM) == 1
    assert report.has_blocking_failures(Severity.MEDIUM) is True


def test_exit_code_strict_errors() -> None:
    report = PolicyReport(results=[_result(PolicyStatus.ERROR, Severity.HIGH)])
    assert report.exit_code(Severity.MEDIUM) == 0  # errors non-blocking by default
    assert report.exit_code(Severity.MEDIUM, strict_errors=True) == 1


def test_all_pass_exit_zero() -> None:
    report = PolicyReport(results=[_result(PolicyStatus.PASS, Severity.HIGH)])
    assert report.exit_code(Severity.INFO) == 0


# --- facts ---------------------------------------------------------------


def test_find_license(tmp_path: Path) -> None:
    assert find_license(tmp_path) is None
    (tmp_path / "LICENSE").write_text("Apache")
    assert find_license(tmp_path) == "LICENSE"


def test_find_license_alternate_name(tmp_path: Path) -> None:
    (tmp_path / "COPYING").write_text("gpl")
    assert find_license(tmp_path) == "COPYING"


def test_branch_protection_requires_branches_key(tmp_path: Path) -> None:
    gh = tmp_path / ".github"
    gh.mkdir()
    settings = gh / "settings.yml"
    settings.write_text("repository:\n  name: x\n")  # no 'branches' key
    assert find_branch_protection_config(tmp_path) is None
    settings.write_text("branches:\n  - name: main\n")
    assert find_branch_protection_config(tmp_path) == ".github/settings.yml"


def test_branch_protection_dedicated_file(tmp_path: Path) -> None:
    gh = tmp_path / ".github"
    gh.mkdir()
    (gh / "branch-protection.json").write_text("{}")
    assert find_branch_protection_config(tmp_path) == ".github/branch-protection.json"


def test_gather_facts_shape(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("x")
    facts = gather_facts(tmp_path)
    assert facts["license"] == {"present": True, "path": "LICENSE"}
    assert facts["branch_protection"] == {"declared": False, "source": None}


def test_gather_facts_accepts_file_target(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("x")
    a_file = tmp_path / "some.py"
    a_file.write_text("print()")
    facts = gather_facts(a_file)  # file target resolves to its parent dir
    assert facts["license"]["present"] is True
