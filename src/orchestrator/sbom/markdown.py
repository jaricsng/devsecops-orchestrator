"""Render an :class:`Sbom` as a Markdown summary."""

from __future__ import annotations

from orchestrator.sbom.models import Sbom


def render_sbom_markdown(sbom: Sbom, *, as_section: bool = False) -> str:
    """Return a Markdown SBOM summary.

    When ``as_section`` is set the top heading is demoted to ``##`` so the block
    can be appended into a larger report.
    """
    h = "##" if as_section else "#"
    lines: list[str] = [f"{h} Software Bill of Materials", ""]
    lines.append(f"- **Source:** `{sbom.source}`")
    lines.append(f"- **Format:** {sbom.bom_format} {sbom.spec_version}".rstrip())
    lines.append(f"- **Components:** {sbom.total}")
    lines.append("")

    if not sbom.components:
        lines.append("No components discovered.")
        lines.append("")
        return "\n".join(lines)

    lines.append(f"{h}# By type")
    lines.append("")
    lines.append("| Type | Count |")
    lines.append("| --- | ---: |")
    for ctype, count in sorted(sbom.counts_by_type.items()):
        lines.append(f"| {ctype} | {count} |")
    lines.append("")

    lines.append(f"{h}# Components")
    lines.append("")
    lines.append("| Component | Version | Type | License |")
    lines.append("| --- | --- | --- | --- |")
    for c in sbom.sorted_components():
        lines.append(
            f"| {_escape(c.name)} | {_escape(c.version or '—')} | {c.type} "
            f"| {_escape(c.license or '(unknown)')} |"
        )
    lines.append("")
    return "\n".join(lines)


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()
