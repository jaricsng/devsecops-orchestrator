"""CLI tests for the scan / report / policy-check commands."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

import orchestrator.cli as cli
from orchestrator import __version__
from orchestrator.models import Finding, ScanReport, Severity
from orchestrator.report import write_reports
from orchestrator.sbom import CYCLONEDX_NAME, SbomError
from tests.conftest import FIXTURES

runner = CliRunner()

CYCLONEDX = (FIXTURES / "syft" / "cyclonedx.json").read_text(encoding="utf-8")


def _sample_report() -> ScanReport:
    return ScanReport(
        target="target",
        findings=[
            Finding(
                tool="bandit",
                severity=Severity.HIGH,
                rule_id="B602",
                message="shell=True",
                file="app.py",
                line=42,
            ),
        ],
        tools_run=["bandit"],
        tools_failed=["gitleaks"],
    )


@pytest.fixture
def stub_scan(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replace run_scanners so CLI tests don't depend on installed tools."""
    captured: dict[str, Any] = {}

    def fake_run_scanners(target: Path, scanners: Any = None, *, timeout: int = 300) -> ScanReport:
        captured["target"] = target
        captured["scanners"] = scanners
        captured["timeout"] = timeout
        return _sample_report()

    monkeypatch.setattr(cli, "run_scanners", fake_run_scanners)
    return captured


# --- basic surface ---------------------------------------------------------


def test_root_help_lists_subcommands() -> None:
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    for command in ("scan", "report", "policy-check"):
        assert command in result.stdout


def test_version_flag() -> None:
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


# --- scan ------------------------------------------------------------------


def test_scan_writes_all_reports(tmp_path: Path, stub_scan: dict[str, Any]) -> None:
    result = runner.invoke(cli.app, ["scan", ".", "-o", str(tmp_path)])
    assert result.exit_code == 0, result.stdout
    assert (tmp_path / "report.md").exists()
    assert (tmp_path / "report.sarif").exists()
    assert (tmp_path / "report.json").exists()
    assert "Total findings: 1" in result.stdout
    assert "gitleaks" in result.stdout  # failed tool reported


def test_scan_select_filters_scanners(tmp_path: Path, stub_scan: dict[str, Any]) -> None:
    result = runner.invoke(
        cli.app, ["scan", ".", "-o", str(tmp_path), "-s", "bandit", "-s", "trivy", "-t", "5"]
    )
    assert result.exit_code == 0, result.stdout
    names = {cls.name for cls in stub_scan["scanners"]}
    assert names == {"bandit", "trivy"}
    assert stub_scan["timeout"] == 5


def test_scan_select_unknown_scanner_errors(tmp_path: Path, stub_scan: dict[str, Any]) -> None:
    result = runner.invoke(cli.app, ["scan", ".", "-o", str(tmp_path), "-s", "nope"])
    assert result.exit_code != 0
    # Normalize whitespace: the boxed error message may soft-wrap across lines.
    normalized = " ".join(result.output.lower().split())
    assert "unknown scanner" in normalized


# --- report ----------------------------------------------------------------


def test_report_renders_markdown_from_saved_json(tmp_path: Path) -> None:
    write_reports(_sample_report(), tmp_path)
    result = runner.invoke(cli.app, ["report", "-i", str(tmp_path), "-f", "markdown"])
    assert result.exit_code == 0
    assert "# Security Scan Report" in result.stdout
    assert "B602" in result.stdout


def test_report_renders_sarif_from_saved_json(tmp_path: Path) -> None:
    write_reports(_sample_report(), tmp_path)
    result = runner.invoke(cli.app, ["report", "-i", str(tmp_path), "-f", "sarif"])
    assert result.exit_code == 0
    assert "2.1.0" in result.stdout


def test_report_missing_json_exits_2(tmp_path: Path) -> None:
    result = runner.invoke(cli.app, ["report", "-i", str(tmp_path)])
    assert result.exit_code == 2


def test_report_bad_format_errors(tmp_path: Path) -> None:
    write_reports(_sample_report(), tmp_path)
    result = runner.invoke(cli.app, ["report", "-i", str(tmp_path), "-f", "pdf"])
    assert result.exit_code != 0


def test_report_merges_sbom_section(tmp_path: Path) -> None:
    write_reports(_sample_report(), tmp_path)
    (tmp_path / CYCLONEDX_NAME).write_text(CYCLONEDX, encoding="utf-8")
    result = runner.invoke(cli.app, ["report", "-i", str(tmp_path), "-f", "markdown"])
    assert result.exit_code == 0
    assert "# Security Scan Report" in result.output
    assert "## Software Bill of Materials" in result.output
    assert "typer" in result.output


# --- sbom ------------------------------------------------------------------


def test_sbom_writes_artifacts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "run_syft", lambda target, **k: CYCLONEDX)
    result = runner.invoke(cli.app, ["sbom", ".", "-o", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "sbom.cyclonedx.json").exists()
    assert (tmp_path / "sbom.md").exists()
    assert "Components: 4" in result.output


def test_sbom_missing_syft_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(target: Path, **k: object) -> str:
        raise SbomError("binary 'syft' not found on PATH")

    monkeypatch.setattr(cli, "run_syft", boom)
    result = runner.invoke(cli.app, ["sbom", ".", "-o", str(tmp_path)])
    assert result.exit_code == 2


# --- plugin loader ---------------------------------------------------------


class _FakeEP:
    def __init__(self, name: str, register: object) -> None:
        self.name = name
        self._register = register

    def load(self) -> object:
        return self._register


def test_load_plugins_registers_command(monkeypatch: pytest.MonkeyPatch) -> None:
    def register(target_app: typer.Typer) -> None:
        @target_app.command(name="from-plugin")
        def _cmd() -> None:  # pragma: no cover - not invoked here
            typer.echo("hi")

    monkeypatch.setattr(cli, "entry_points", lambda group: [_FakeEP("demo", register)])
    fresh = typer.Typer()
    loaded = cli.load_plugins(fresh)
    assert loaded == ["demo"]
    result = runner.invoke(fresh, ["--help"])
    assert "from-plugin" in result.output


def test_load_plugins_skips_broken_plugin(monkeypatch: pytest.MonkeyPatch) -> None:
    def bad(target_app: typer.Typer) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "entry_points", lambda group: [_FakeEP("broken", bad)])
    loaded = cli.load_plugins(typer.Typer())
    assert loaded == []  # failure is swallowed, core stays usable


# policy-check is covered in test_policy_cli.py (it is a real gate as of Phase 3).
