"""Entry point that registers the ``cloud-check`` command on the core CLI.

The core ``orchestrator`` app discovers this via the ``orchestrator.plugins``
entry-point group and calls :func:`register` at startup, so ``cloud-check`` only
appears when this plugin is installed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from botocore.exceptions import BotoCoreError, ClientError
from orchestrator.models import Severity

from orchestrator_cloud_aws.engine import run_cloud_check
from orchestrator_cloud_aws.report import render_drift_markdown


def register(app: typer.Typer) -> None:
    """Add the ``cloud-check`` command to ``app``."""

    @app.command(name="cloud-check")
    def cloud_check(
        region: Annotated[
            str | None,
            typer.Option("--region", "-r", help="AWS region to inspect."),
        ] = None,
        profile: Annotated[
            str | None,
            typer.Option("--profile", "-p", help="AWS named profile to use."),
        ] = None,
        fail_on: Annotated[
            Severity,
            typer.Option(
                "--fail-on",
                help="Minimum drift severity that fails the command.",
                case_sensitive=False,
            ),
        ] = Severity.MEDIUM,
        output_dir: Annotated[
            Path | None,
            typer.Option("--output-dir", "-o", help="If set, write cloud-report.md here."),
        ] = None,
    ) -> None:
        """Cross-reference live AWS state against the policy baseline and flag drift."""
        try:
            report = run_cloud_check(profile=profile, region=region)
        except (BotoCoreError, ClientError) as exc:
            typer.secho(f"cloud-check failed (AWS error): {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2) from exc

        for f in report.sorted_findings():
            typer.secho(
                f"[DRIFT] {f.location} ({f.check_id}, ~{f.checkov_id}) — {f.message}",
                fg=typer.colors.RED,
            )
        typer.echo(f"\nAccount: {report.account or 'unknown'}  Drift findings: {report.total}")

        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            report_path = output_dir / "cloud-report.md"
            report_path.write_text(render_drift_markdown(report), encoding="utf-8")
            typer.echo(f"Wrote drift report: {report_path}")

        code = report.exit_code(fail_on)
        if code != 0:
            typer.secho(
                f"Cloud drift gate failed (threshold: {fail_on.value}).",
                fg=typer.colors.RED,
                err=True,
            )
        raise typer.Exit(code=code)
