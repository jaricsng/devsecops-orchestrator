"""Render a :class:`PolicyReport` as Markdown / plain text for the CLI."""

from __future__ import annotations

from orchestrator.policy.models import PolicyReport, PolicyStatus

_STATUS_EMOJI = {
    PolicyStatus.PASS: "✅",
    PolicyStatus.FAIL: "❌",
    PolicyStatus.ERROR: "⚠️",
}


def render_policy_markdown(report: PolicyReport) -> str:
    """Return a Markdown policy report body."""
    lines: list[str] = ["# Policy Check Report", ""]
    lines.append(f"- **Target:** `{report.target}`")
    lines.append(f"- **Passed:** {len(report.passed)}")
    lines.append(f"- **Failed:** {len(report.failures)}")
    lines.append(f"- **Errored:** {len(report.errors)}")
    lines.append("")
    lines.append("| Status | Policy | Engine | Severity | Resource | Detail |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for r in sorted(report.results, key=lambda x: (x.status.value, -x.severity.rank, x.policy_id)):
        detail = _escape(r.message or (r.remediation or ""))
        resource = f"`{r.resource}`" if r.resource else "—"
        lines.append(
            f"| {_STATUS_EMOJI[r.status]} {r.status.value} | `{r.policy_id}` | {r.engine} "
            f"| {r.severity.value} | {resource} | {detail} |"
        )
    lines.append("")
    return "\n".join(lines)


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ").strip()
