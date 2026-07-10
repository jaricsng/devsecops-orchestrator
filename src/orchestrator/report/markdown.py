"""Render a :class:`ScanReport` as a human-readable Markdown document."""

from __future__ import annotations

from orchestrator.models import ScanReport, Severity

_SEVERITY_EMOJI = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}


def render_markdown(report: ScanReport) -> str:
    """Return a Markdown report body for ``report``."""
    lines: list[str] = []
    lines.append("# Security Scan Report")
    lines.append("")
    lines.append(f"- **Target:** `{report.target}`")
    lines.append(f"- **Generated:** {report.generated_at.isoformat()}")
    lines.append(f"- **Scanners run:** {', '.join(report.tools_run) or 'none'}")
    if report.tools_failed:
        lines.append(f"- **Scanners skipped/failed:** {', '.join(report.tools_failed)}")
    lines.append(f"- **Total findings:** {report.total}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | ---: |")
    for sev, count in report.counts_by_severity.items():
        lines.append(f"| {_SEVERITY_EMOJI[sev]} {sev.value.capitalize()} | {count} |")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No findings. 🎉")
        lines.append("")
        return "\n".join(lines)

    lines.append("| Severity | Tool | Rule | Location | Message |")
    lines.append("| --- | --- | --- | --- | --- |")
    for f in report.sorted_findings():
        message = _escape_cell(f.message)
        lines.append(
            f"| {_SEVERITY_EMOJI[f.severity]} {f.severity.value.capitalize()} "
            f"| {f.tool} | `{_escape_cell(f.rule_id)}` | `{f.location}` | {message} |"
        )
    lines.append("")
    return "\n".join(lines)


def _escape_cell(text: str) -> str:
    """Make text safe for a Markdown table cell (no pipes / line breaks)."""
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ").strip()
