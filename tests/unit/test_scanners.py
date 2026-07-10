"""Unit tests for scanner parsers and the subprocess base plumbing."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from orchestrator.models import Finding, Severity
from orchestrator.scanners import (
    BanditScanner,
    GitleaksScanner,
    PipAuditScanner,
    ScannerError,
    SemgrepScanner,
    TrivyScanner,
    run_scanners_instances,
)
from orchestrator.scanners.base import Scanner
from tests.conftest import load_fixture

TARGET = Path(".")


# --- per-scanner parser tests ---------------------------------------------


def test_bandit_parse_valid() -> None:
    findings = BanditScanner().parse(load_fixture("bandit/valid.json"), TARGET)
    assert len(findings) == 2
    high = findings[0]
    assert high.tool == "bandit"
    assert high.severity is Severity.HIGH
    assert high.rule_id == "B602"
    assert high.line == 42
    assert findings[1].severity is Severity.LOW


def test_pip_audit_parse_valid_skips_clean_packages() -> None:
    findings = PipAuditScanner().parse(load_fixture("pip_audit/valid.json"), TARGET)
    assert len(findings) == 1  # requests has no vulns
    f = findings[0]
    assert f.rule_id == "PYSEC-2019-179"
    assert f.severity is Severity.HIGH  # pip-audit default
    assert "flask" in f.message and "0.12.3" in f.message
    assert f.file is None


def test_pip_audit_parse_legacy_list_shape() -> None:
    findings = PipAuditScanner().parse(load_fixture("pip_audit/legacy_list.json"), TARGET)
    assert len(findings) == 1
    assert findings[0].rule_id == "PYSEC-2019-217"


def test_gitleaks_parse_valid_all_high() -> None:
    findings = GitleaksScanner().parse(load_fixture("gitleaks/valid.json"), TARGET)
    assert len(findings) == 2
    assert all(f.severity is Severity.HIGH for f in findings)
    assert findings[0].rule_id == "generic-api-key"
    assert findings[0].file == "config/settings.py"
    assert findings[0].line == 12


def test_trivy_parse_valid_covers_all_categories() -> None:
    findings = TrivyScanner().parse(load_fixture("trivy/valid.json"), TARGET)
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {"CVE-2023-32681", "DS002", "aws-access-key-id"}
    by_id = {f.rule_id: f for f in findings}
    assert by_id["CVE-2023-32681"].severity is Severity.MEDIUM
    assert "requests" in by_id["CVE-2023-32681"].message
    assert by_id["DS002"].severity is Severity.HIGH
    assert by_id["DS002"].line == 1
    assert by_id["aws-access-key-id"].severity is Severity.CRITICAL


def test_semgrep_parse_valid_severity_mapping() -> None:
    findings = SemgrepScanner().parse(load_fixture("semgrep/valid.json"), TARGET)
    assert len(findings) == 2
    assert findings[0].severity is Severity.HIGH  # ERROR -> HIGH
    assert findings[0].line == 42
    assert findings[1].severity is Severity.MEDIUM  # WARNING -> MEDIUM


# --- empty / malformed shapes: never raise, just yield nothing -------------

ALL_PARSERS = [
    BanditScanner(),
    PipAuditScanner(),
    GitleaksScanner(),
    TrivyScanner(),
    SemgrepScanner(),
]


@pytest.mark.parametrize("scanner", ALL_PARSERS, ids=lambda s: s.name)
def test_parse_empty_object_yields_nothing(scanner: Scanner) -> None:
    assert scanner.parse({}, TARGET) == []


@pytest.mark.parametrize("scanner", ALL_PARSERS, ids=lambda s: s.name)
def test_parse_empty_array_yields_nothing(scanner: Scanner) -> None:
    assert scanner.parse([], TARGET) == []


@pytest.mark.parametrize("scanner", ALL_PARSERS, ids=lambda s: s.name)
def test_parse_unexpected_type_yields_nothing(scanner: Scanner) -> None:
    assert scanner.parse("not the shape we expect", TARGET) == []


# --- base subprocess behavior ---------------------------------------------


class _FakeProc:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _patch_run(monkeypatch: pytest.MonkeyPatch, proc: _FakeProc) -> None:
    monkeypatch.setattr("orchestrator.scanners.base.shutil.which", lambda _b: "/usr/bin/tool")

    def fake_run(*_a: Any, **_k: Any) -> _FakeProc:
        return proc

    monkeypatch.setattr(subprocess, "run", fake_run)


def test_run_missing_binary_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("orchestrator.scanners.base.shutil.which", lambda _b: None)
    with pytest.raises(ScannerError, match="not found on PATH"):
        BanditScanner().run(TARGET)


def test_run_success_parses_output(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    payload = json.dumps(load_fixture("bandit/valid.json"))
    _patch_run(monkeypatch, _FakeProc(returncode=1, stdout=payload))  # bandit exits 1 w/ findings
    findings = BanditScanner().run(TARGET)
    assert len(findings) == 2


def test_run_unexpected_exit_code_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_run(monkeypatch, _FakeProc(returncode=2, stderr="boom: something broke"))
    with pytest.raises(ScannerError, match="exited 2"):
        BanditScanner().run(TARGET)


def test_run_malformed_json_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_run(monkeypatch, _FakeProc(returncode=0, stdout="{ not json"))
    with pytest.raises(ScannerError, match="could not parse JSON"):
        BanditScanner().run(TARGET)


def test_run_empty_output_is_no_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_run(monkeypatch, _FakeProc(returncode=0, stdout="   "))
    assert BanditScanner().run(TARGET) == []


def test_run_timeout_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("orchestrator.scanners.base.shutil.which", lambda _b: "/usr/bin/tool")

    def fake_run(*_a: Any, **_k: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="tool", timeout=1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(ScannerError, match="timed out"):
        BanditScanner().run(TARGET)


# --- aggregation ----------------------------------------------------------


class _StubOk(Scanner):
    name = "stub-ok"

    def build_args(self, target: Path) -> list[str]:  # pragma: no cover - unused
        return []

    def parse(self, payload: Any, target: Path) -> list[Finding]:  # pragma: no cover - unused
        return []

    def run(self, target: Path) -> list[Finding]:
        return [Finding(tool=self.name, severity=Severity.LOW, rule_id="X", message="ok")]


class _StubFail(Scanner):
    name = "stub-fail"

    def build_args(self, target: Path) -> list[str]:  # pragma: no cover - unused
        return []

    def parse(self, payload: Any, target: Path) -> list[Finding]:  # pragma: no cover - unused
        return []

    def run(self, target: Path) -> list[Finding]:
        raise ScannerError("nope")


def test_run_scanners_instances_records_run_and_failed() -> None:
    report = run_scanners_instances([_StubOk(), _StubFail()], TARGET)
    assert report.total == 1
    assert report.tools_run == ["stub-ok"]
    assert report.tools_failed == ["stub-fail"]


@pytest.mark.parametrize("scanner", ALL_PARSERS, ids=lambda s: s.name)
def test_build_args_includes_binary_and_json(scanner: Scanner) -> None:
    args = scanner.build_args(Path("/some/target"))
    assert args[0] == scanner.binary
    assert "json" in " ".join(args).lower()


def test_pip_audit_build_args_uses_requirements_when_present(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask==0.5\n")
    args = PipAuditScanner().build_args(tmp_path)
    assert "-r" in args
    assert str(tmp_path / "requirements.txt") in args


def test_pip_audit_build_args_without_requirements(tmp_path: Path) -> None:
    args = PipAuditScanner().build_args(tmp_path)
    assert "-r" not in args


def test_pip_audit_build_args_file_target(tmp_path: Path) -> None:
    req = tmp_path / "reqs.txt"
    req.write_text("flask==0.5\n")
    args = PipAuditScanner().build_args(req)
    assert str(req) in args


def test_is_available_reflects_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("orchestrator.scanners.base.shutil.which", lambda _b: None)
    assert BanditScanner().is_available() is False
    monkeypatch.setattr("orchestrator.scanners.base.shutil.which", lambda _b: "/usr/bin/bandit")
    assert BanditScanner().is_available() is True


def test_relativize_and_line_helpers(tmp_path: Path) -> None:
    inside = tmp_path / "pkg" / "mod.py"
    inside.parent.mkdir(parents=True)
    inside.write_text("x = 1\n")
    assert Scanner._relativize(str(inside), tmp_path) == "pkg/mod.py"
    assert Scanner._relativize(None, tmp_path) is None
    assert Scanner._relativize("/outside/elsewhere.py", tmp_path) == "/outside/elsewhere.py"
    assert Scanner._line_number("15") == 15
    assert Scanner._line_number(0) is None
    assert Scanner._line_number("nope") is None
