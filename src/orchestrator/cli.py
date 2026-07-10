"""Typer entrypoint for the devsecops-orchestrator CLI.

Provides ``scan``, ``report``, ``policy-check``, and ``sbom``. Optional plugins
(e.g. ``orchestrator-cloud-aws``) register additional subcommands at import time
via the ``orchestrator.plugins`` entry-point group, keeping the core tool
provider-agnostic.
"""

from __future__ import annotations

from importlib.metadata import entry_points
from pathlib import Path
from typing import Annotated

import typer

from orchestrator import __version__
from orchestrator.models import ScanReport, Severity
from orchestrator.policy import PolicyStatus, render_policy_markdown, run_policy_check
from orchestrator.report import render_markdown, render_sarif_json, write_reports
from orchestrator.report.writer import JSON_NAME, load_report
from orchestrator.sbom import (
    CYCLONEDX_NAME,
    SBOM_MARKDOWN_NAME,
    SbomError,
    parse_cyclonedx,
    render_sbom_markdown,
    run_syft,
)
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
        markdown = render_markdown(scan_report)
        # Merge an SBOM section into the final report when one is present.
        sbom_path = input_dir / CYCLONEDX_NAME
        if sbom_path.exists():
            sbom = parse_cyclonedx(sbom_path.read_text(encoding="utf-8"), source=scan_report.target)
            markdown += "\n" + render_sbom_markdown(sbom, as_section=True)
        typer.echo(markdown)
    elif normalized == "sarif":
        typer.echo(render_sarif_json(scan_report))
    else:
        raise typer.BadParameter("format must be 'markdown' or 'sarif'")


@app.command()
def sbom(
    target: Annotated[
        Path,
        typer.Argument(
            help="Path to the repository or directory to inventory.",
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
            help="Directory to write sbom.cyclonedx.json and sbom.md into.",
        ),
    ] = Path("."),
    timeout: Annotated[
        int,
        typer.Option("--timeout", "-t", help="syft timeout in seconds.", min=1),
    ] = 300,
) -> None:
    """Generate a CycloneDX SBOM for TARGET using syft."""
    try:
        raw = run_syft(target, timeout=timeout)
    except SbomError as exc:
        typer.secho(f"SBOM generation failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    sbom_obj = parse_cyclonedx(raw, source=str(target))
    output_dir.mkdir(parents=True, exist_ok=True)
    cyclonedx_path = output_dir / CYCLONEDX_NAME
    markdown_path = output_dir / SBOM_MARKDOWN_NAME
    cyclonedx_path.write_text(raw, encoding="utf-8")
    markdown_path.write_text(render_sbom_markdown(sbom_obj), encoding="utf-8")

    typer.echo(f"Components: {sbom_obj.total}")
    typer.echo(f"Wrote CycloneDX: {cyclonedx_path}")
    typer.echo(f"Wrote summary: {markdown_path}")


_STATUS_MARK = {
    PolicyStatus.PASS: ("PASS", typer.colors.GREEN),
    PolicyStatus.FAIL: ("FAIL", typer.colors.RED),
    PolicyStatus.ERROR: ("ERROR", typer.colors.YELLOW),
}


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
    fail_on: Annotated[
        Severity,
        typer.Option(
            "--fail-on",
            help="Minimum failure severity that fails the command (build gate).",
            case_sensitive=False,
        ),
    ] = Severity.MEDIUM,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict/--no-strict",
            help="Also fail the command when a policy could not be evaluated (ERROR).",
        ),
    ] = False,
    output_dir: Annotated[
        Path | None,
        typer.Option(
            "--output-dir",
            "-o",
            help="If set, also write policy-report.md into this directory.",
        ),
    ] = None,
    timeout: Annotated[
        int,
        typer.Option("--timeout", "-t", help="Per-engine timeout in seconds.", min=1),
    ] = 180,
) -> None:
    """Evaluate policy-as-code against TARGET and gate the build on violations."""
    report = run_policy_check(target, timeout=timeout)

    for r in sorted(report.results, key=lambda x: (x.status.value, -x.severity.rank, x.policy_id)):
        label, color = _STATUS_MARK[r.status]
        detail = f" — {r.message}" if r.message else ""
        typer.secho(f"[{label:5}] {r.policy_id} ({r.engine}){detail}", fg=color)

    typer.echo(
        f"\nPassed: {len(report.passed)}  Failed: {len(report.failures)}  "
        f"Errored: {len(report.errors)}"
    )

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "policy-report.md"
        report_path.write_text(render_policy_markdown(report), encoding="utf-8")
        typer.echo(f"Wrote policy report: {report_path}")

    code = report.exit_code(fail_on, strict_errors=strict)
    if code != 0:
        typer.secho(
            f"Policy gate failed (threshold: {fail_on.value}).", fg=typer.colors.RED, err=True
        )
    raise typer.Exit(code=code)


PLUGIN_GROUP = "orchestrator.plugins"


def load_plugins(target_app: typer.Typer = app) -> list[str]:
    """Discover and register installed CLI plugins.

    Each entry point in the ``orchestrator.plugins`` group must resolve to a
    ``register(app)`` callable that adds commands/sub-apps to ``target_app``.
    A plugin that fails to load is skipped with a warning rather than breaking
    the whole CLI. Returns the names of successfully loaded plugins.
    """
    loaded: list[str] = []
    for ep in entry_points(group=PLUGIN_GROUP):
        try:
            register = ep.load()
            register(target_app)
            loaded.append(ep.name)
        except Exception as exc:  # noqa: BLE001 - a bad plugin must not break core
            typer.secho(
                f"Warning: failed to load plugin '{ep.name}': {exc}",
                fg=typer.colors.YELLOW,
                err=True,
            )
    return loaded


load_plugins()


if __name__ == "__main__":  # pragma: no cover
    app()
