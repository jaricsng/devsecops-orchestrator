"""Drift model aggregation and Markdown rendering."""

from __future__ import annotations

from orchestrator.models import Severity

from orchestrator_cloud_aws.models import DriftFinding, DriftReport
from orchestrator_cloud_aws.report import render_drift_markdown


def _finding(severity: Severity, rid: str = "b", service: str = "s3") -> DriftFinding:
    return DriftFinding(
        service=service,
        resource_type="bucket",
        resource_id=rid,
        check_id="s3-bucket-public",
        checkov_id="CKV_AWS_53",
        severity=severity,
        expected="private",
        actual="public",
        message="drift",
    )


def test_finding_location() -> None:
    assert _finding(Severity.HIGH, "mybucket").location == "s3:bucket/mybucket"


def test_report_counts_and_sorting() -> None:
    report = DriftReport(
        findings=[_finding(Severity.LOW, "a"), _finding(Severity.HIGH, "b")],
        checks_run=["s3-bucket-public"],
    )
    assert report.total == 2
    assert report.counts_by_severity[Severity.HIGH] == 1
    assert report.sorted_findings()[0].severity is Severity.HIGH  # worst first


def test_exit_code_threshold() -> None:
    low = DriftReport(findings=[_finding(Severity.LOW)])
    assert low.exit_code(Severity.MEDIUM) == 0
    assert low.exit_code(Severity.LOW) == 1
    high = DriftReport(findings=[_finding(Severity.HIGH)])
    assert high.exit_code(Severity.MEDIUM) == 1


def test_render_markdown_with_and_without_findings() -> None:
    empty = render_drift_markdown(DriftReport(checks_run=["s3-bucket-public"]))
    assert "No drift detected" in empty

    md = render_drift_markdown(
        DriftReport(findings=[_finding(Severity.HIGH, "pub")], account="123456789012")
    )
    assert "# Cloud Drift Report" in md
    assert "s3:bucket/pub" in md
    assert "CKV_AWS_53" in md
