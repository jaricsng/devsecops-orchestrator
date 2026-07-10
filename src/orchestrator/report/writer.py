"""Persist a :class:`ScanReport` to disk in the pipeline's artifact formats."""

from __future__ import annotations

from pathlib import Path

from orchestrator.models import ScanReport
from orchestrator.report.markdown import render_markdown
from orchestrator.report.sarif import render_sarif_json

MARKDOWN_NAME = "report.md"
SARIF_NAME = "report.sarif"
JSON_NAME = "report.json"


def write_reports(report: ScanReport, output_dir: Path) -> dict[str, Path]:
    """Write Markdown, SARIF, and canonical JSON reports into ``output_dir``.

    The JSON copy is the machine-readable source of truth that ``orchestrator
    report`` reloads to re-render without re-scanning. Returns a mapping of
    format name to the path written.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / MARKDOWN_NAME
    sarif_path = output_dir / SARIF_NAME
    json_path = output_dir / JSON_NAME

    md_path.write_text(render_markdown(report), encoding="utf-8")
    sarif_path.write_text(render_sarif_json(report), encoding="utf-8")
    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    return {"markdown": md_path, "sarif": sarif_path, "json": json_path}


def load_report(json_path: Path) -> ScanReport:
    """Reload a :class:`ScanReport` previously written by :func:`write_reports`."""
    return ScanReport.model_validate_json(json_path.read_text(encoding="utf-8"))
