"""Typer entrypoint for the devsecops-orchestrator CLI.

Phase 1 wires up the command surface with stubbed subcommands so the pipeline
integration points exist before real scanning/policy/report logic lands in later
phases. Each subcommand accepts its eventual arguments but only reports intent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from orchestrator import __version__

app = typer.Typer(
    name="orchestrator",
    help="Orchestrate security scanning, policy-as-code enforcement, and SBOM generation.",
    no_args_is_help=True,
    add_completion=False,
)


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
) -> None:
    """Run the configured security scanners against TARGET (stub in Phase 1)."""
    typer.echo(f"[scan] stub — would scan {target}")
    typer.echo("[scan] real scanners land in Phase 2.")


@app.command()
def report(
    input_dir: Annotated[
        Path,
        typer.Option(
            "--input",
            "-i",
            help="Directory holding scan results to render into a report.",
        ),
    ] = Path("."),
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Report output format (markdown or sarif).",
        ),
    ] = "markdown",
) -> None:
    """Render aggregated findings into a report (stub in Phase 1)."""
    typer.echo(f"[report] stub — would render {fmt} report from {input_dir}")
    typer.echo("[report] Markdown + SARIF generators land in Phase 2.")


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
