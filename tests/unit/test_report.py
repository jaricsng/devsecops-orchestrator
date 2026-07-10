"""Unit tests for the Markdown / SARIF generators and the report writer."""

from __future__ import annotations

from pathlib import Path

from orchestrator.models import Finding, ScanReport, Severity
from orchestrator.report import (
    load_report,
    render_markdown,
    render_sarif,
    render_sarif_json,
    write_reports,
)


def _report() -> ScanReport:
    return ScanReport(
        target="myrepo",
        findings=[
            Finding(
                tool="trivy",
                severity=Severity.CRITICAL,
                rule_id="CVE-1",
                message="bad | thing\nsecond line",
                file="a.py",
                line=3,
            ),
            Finding(
                tool="bandit",
                severity=Severity.LOW,
                rule_id="B101",
                message="assert used",
                file="b.py",
                line=1,
            ),
            Finding(
                tool="pip-audit", severity=Severity.HIGH, rule_id="PYSEC-1", message="vuln dep"
            ),
        ],
        tools_run=["trivy", "bandit", "pip-audit"],
        tools_failed=["gitleaks"],
    )


def test_markdown_contains_summary_and_findings() -> None:
    md = render_markdown(_report())
    assert "# Security Scan Report" in md
    assert "myrepo" in md
    assert "**Total findings:** 3" in md
    assert "gitleaks" in md  # failed tool surfaced
    # worst-first ordering: CVE row appears before the LOW bandit row
    assert md.index("CVE-1") < md.index("B101")


def test_markdown_escapes_pipes_and_newlines() -> None:
    md = render_markdown(_report())
    assert "bad \\| thing second line" in md
    assert "\nsecond line" not in md.split("## Findings")[1]


def test_markdown_empty_report() -> None:
    md = render_markdown(ScanReport())
    assert "No findings" in md
    assert "**Total findings:** 0" in md


def test_sarif_structure_and_levels() -> None:
    sarif = render_sarif(_report())
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    runs = {run["tool"]["driver"]["name"]: run for run in sarif["runs"]}
    # Only tools that actually ran get a SARIF run; failed tools (gitleaks) do not.
    assert set(runs) == {"trivy", "bandit", "pip-audit"}
    assert "gitleaks" not in runs

    trivy_result = runs["trivy"]["results"][0]
    assert trivy_result["level"] == "error"  # CRITICAL -> error
    assert trivy_result["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
    assert runs["bandit"]["results"][0]["level"] == "note"  # LOW -> note

    # a finding without a file has no locations key
    pip_result = runs["pip-audit"]["results"][0]
    assert "locations" not in pip_result


def test_sarif_rule_dedup_and_index() -> None:
    report = ScanReport(
        findings=[
            Finding(
                tool="bandit",
                severity=Severity.LOW,
                rule_id="B101",
                message="one",
                file="a.py",
                line=1,
            ),
            Finding(
                tool="bandit",
                severity=Severity.LOW,
                rule_id="B101",
                message="two",
                file="b.py",
                line=2,
            ),
        ],
        tools_run=["bandit"],
    )
    run = render_sarif(report)["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 1  # deduped
    assert all(r["ruleIndex"] == 0 for r in run["results"])


def test_sarif_json_is_serializable() -> None:
    text = render_sarif_json(_report())
    assert text.strip().startswith("{")
    assert "2.1.0" in text


def test_write_and_load_roundtrip(tmp_path: Path) -> None:
    report = _report()
    written = write_reports(report, tmp_path)
    assert (tmp_path / "report.md").exists()
    assert (tmp_path / "report.sarif").exists()
    assert (tmp_path / "report.json").exists()
    assert set(written) == {"markdown", "sarif", "json"}

    reloaded = load_report(written["json"])
    assert reloaded.total == report.total
    assert reloaded.target == "myrepo"
    assert reloaded.tools_failed == ["gitleaks"]
    assert reloaded.sorted_findings()[0].rule_id == "CVE-1"


def test_write_reports_creates_missing_dir(tmp_path: Path) -> None:
    nested = tmp_path / "out" / "nested"
    write_reports(ScanReport(), nested)
    assert (nested / "report.json").exists()
