"""Typer entrypoint for the devsecops-orchestrator CLI.

``scan`` and ``report`` are live as of Phase 2; ``policy-check`` remains a stub
until Phase 3.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from orchestrator import __version__
from orchestrator.models import ScanReport
from orchestrator.report import render_markdown, render_sarif_json, write_reports
from orchestrator.report.writer import JSON_NAME, load_report
from orchestrator.scanners import ALL_SCANNERS, run_scanners

app = typer.Typer(
    name="orchestrator",
    help="Orchestrate security scanning, policy-as-code enforcement, and SBOM generation.",
    no_args_is_help=True,
    add_completion=False,
)

_SCANNER_NAMES = [cls.name for cls in ALL_SCANNERS]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"orchestrator {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-V",
            help="Show the orchestrator version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = None,
) -> None:
    """devsecops-orchestrator command-line interface."""


def _selected_scanners(select: list[str] | None) -> tuple[type, ...]:
    """Resolve a ``--select`` list into scanner classes, erroring on unknown names."""
    if not select:
        return ALL_SCANNERS
    wanted = {name.strip().lower() for name in select}
    unknown = wanted - set(_SCANNER_NAMES)
    if unknown:
        raise typer.BadParameter(
            f"unknown scanner(s): {', '.join(sorted(unknown))}. "
            f"Available: {', '.join(_SCANNER_NAMES)}"
        )
    return tuple(cls for cls in ALL_SCANNERS if cls.name in wanted)


def _print_summary(report: ScanReport) -> None:
    typer.echo(f"Scanners run: {', '.join(report.tools_run) or 'none'}")
    if report.tools_failed:
        typer.secho(
            f"Scanners skipped/failed: {', '.join(report.tools_failed)}",
            fg=typer.colors.YELLOW,
        )
    for sev, count in report.counts_by_severity.items():
        if count:
            typer.echo(f"  {sev.value.capitalize():>8}: {count}")
    typer.echo(f"Total findings: {report.total}")


@app.command()
def scan(
    target: Annotated[
        Path,
        typer.Argument(
            help="Path to the repository or directory to scan.",
            exists=True,
            file_okay=True,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    output_dir: Annotated[
        Path,
        typer.Option(
            "--output-dir",
            "-o",
            help="Directory to write report.md, report.sarif, and report.json into.",
        ),
    ] = Path("."),
    select: Annotated[
        list[str] | None,
        typer.Option(
            "--select",
            "-s",
            help=f"Limit to specific scanners ({', '.join(_SCANNER_NAMES)}). Repeatable.",
        ),
    ] = None,
    timeout: Annotated[
        int,
        typer.Option("--timeout", "-t", help="Per-scanner timeout in seconds.", min=1),
    ] = 300,
) -> None:
    """Run the configured security scanners against TARGET and write reports."""
    scanners = _selected_scanners(select)
    report = run_scanners(target, scanners, timeout=timeout)
    written = write_reports(report, output_dir)
    _print_summary(report)
    for fmt, path in written.items():
        typer.echo(f"Wrote {fmt}: {path}")


@app.command()
def report(
    input_dir: Annotated[
        Path,
        typer.Option(
            "--input",
            "-i",
            help="Directory holding a report.json produced by `scan`.",
        ),
    ] = Path("."),
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Report output format: markdown or sarif.",
        ),
    ] = "markdown",
) -> None:
    """Re-render a previously produced report.json as Markdown or SARIF (to stdout)."""
    json_path = input_dir / JSON_NAME
    if not json_path.exists():
        typer.secho(
            f"No {JSON_NAME} found in {input_dir}. Run `orchestrator scan` first.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    scan_report = load_report(json_path)
    normalized = fmt.strip().lower()
    if normalized == "markdown":
        typer.echo(render_markdown(scan_report))
    elif normalized == "sarif":
        typer.echo(render_sarif_json(scan_report))
    else:
        raise typer.BadParameter("format must be 'markdown' or 'sarif'")


@app.command(name="policy-check")
def policy_check(
    target: Annotated[
        Path,
        typer.Argument(
            help="Path to the repository or directory to evaluate against policy.",
            exists=True,
            file_okay=True,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
) -> None:
    """Evaluate policy-as-code against TARGET and gate the build (stub in Phase 1)."""
    typer.echo(f"[policy-check] stub — would evaluate policy against {target}")
    typer.echo("[policy-check] Checkov + OPA gating lands in Phase 3.")


if __name__ == "__main__":  # pragma: no cover
    app()
