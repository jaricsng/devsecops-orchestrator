"""Render a :class:`DriftReport` as Markdown."""

from __future__ import annotations

from orchestrator_cloud_aws.models import DriftReport


def render_drift_markdown(report: DriftReport) -> str:
    """Return a Markdown drift report body."""
    lines: list[str] = ["# Cloud Drift Report", ""]
    lines.append(f"- **Account:** {report.account or 'unknown'}")
    lines.append(f"- **Region:** {report.region or 'default'}")
    lines.append(f"- **Checks run:** {', '.join(report.checks_run) or 'none'}")
    lines.append(f"- **Drift findings:** {report.total}")
    lines.append("")

    if not report.findings:
        lines.append("No drift detected. ✅")
        lines.append("")
        return "\n".join(lines)

    lines.append("| Severity | Resource | Check | Cross-ref | Expected | Actual |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for f in report.sorted_findings():
        lines.append(
            f"| {f.severity.value} | `{f.location}` | `{f.check_id}` "
            f"| {f.checkov_id or '—'} | {_escape(f.expected)} | {_escape(f.actual)} |"
        )
    lines.append("")
    return "\n".join(lines)


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()
