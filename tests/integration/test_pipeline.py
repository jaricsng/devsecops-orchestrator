"""End-to-end pipeline test against the sample_repo fixture.

Exercises the full `scan -> policy-check -> sbom -> report` sequence through the
CLI. External scanner/engine binaries are not required: scanners degrade to
tools_failed, policy engines that are absent degrade to ERROR, and syft is
stubbed. The sample repo is clean, so the policy gate passes.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

import orchestrator.cli as cli
from tests.conftest import FIXTURES

_HAS_POLICY_ENGINES = shutil.which("opa") is not None and shutil.which("checkov") is not None

runner = CliRunner()
SAMPLE_REPO = FIXTURES / "sample_repo"
CYCLONEDX = (FIXTURES / "syft" / "cyclonedx.json").read_text(encoding="utf-8")


def test_full_pipeline_on_clean_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "run_syft", lambda target, **k: CYCLONEDX)

    # 1. scan -> writes report.{md,sarif,json}
    scan = runner.invoke(cli.app, ["scan", str(SAMPLE_REPO), "-o", str(tmp_path)])
    assert scan.exit_code == 0, scan.output
    assert (tmp_path / "report.json").exists()
    assert (tmp_path / "report.sarif").exists()

    # 2. policy-check -> clean sample repo passes the gate (exit 0)
    policy = runner.invoke(cli.app, ["policy-check", str(SAMPLE_REPO), "--fail-on", "high"])
    assert policy.exit_code == 0, policy.output

    # 3. sbom -> writes CycloneDX + summary
    sbom = runner.invoke(cli.app, ["sbom", str(SAMPLE_REPO), "-o", str(tmp_path)])
    assert sbom.exit_code == 0, sbom.output
    assert (tmp_path / "sbom.cyclonedx.json").exists()

    # 4. report -> merges scan findings + SBOM into one Markdown document
    report = runner.invoke(cli.app, ["report", "-i", str(tmp_path), "-f", "markdown"])
    assert report.exit_code == 0, report.output
    assert "# Security Scan Report" in report.output
    assert "## Software Bill of Materials" in report.output


@pytest.mark.skipif(not _HAS_POLICY_ENGINES, reason="opa and checkov binaries required")
def test_policy_gate_blocks_dirty_repo(tmp_path: Path) -> None:
    # a repo with no LICENSE and a root-user Dockerfile must fail the gate
    (tmp_path / "Dockerfile").write_text('FROM python:3.12\nCMD ["python"]\n', encoding="utf-8")
    result = runner.invoke(cli.app, ["policy-check", str(tmp_path), "--fail-on", "medium"])
    assert result.exit_code == 1
    assert "FAIL" in result.output
