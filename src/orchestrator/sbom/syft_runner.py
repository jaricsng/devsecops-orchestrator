"""Generate a normalized SBOM by wrapping syft's CycloneDX-JSON output.

``syft scan <target> -o cyclonedx-json`` emits a CycloneDX document; we parse its
``components`` array into :class:`SbomComponent` objects, tolerating the several
shapes CycloneDX allows for licenses.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from orchestrator.sbom.models import Sbom, SbomComponent

SYFT_BINARY = "syft"


class SbomError(RuntimeError):
    """Raised when the SBOM cannot be generated (missing syft, crash, bad output)."""


def syft_available() -> bool:
    return shutil.which(SYFT_BINARY) is not None


def run_syft(target: Path, *, timeout: int = 300) -> str:
    """Run syft against ``target`` and return the raw CycloneDX-JSON document."""
    if not syft_available():
        raise SbomError(f"binary '{SYFT_BINARY}' not found on PATH")

    args = [SYFT_BINARY, "scan", str(target), "-o", "cyclonedx-json", "-q"]
    try:
        proc = subprocess.run(  # noqa: S603 - args built from trusted config
            args, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise SbomError(f"syft timed out after {timeout}s") from exc
    except OSError as exc:  # pragma: no cover - defensive
        raise SbomError(f"syft failed to execute: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        last = detail.splitlines()[-1] if detail else ""
        raise SbomError(f"syft exited {proc.returncode}" + (f": {last}" if last else ""))
    return proc.stdout


def generate_sbom(target: Path, *, timeout: int = 300) -> Sbom:
    """Run syft against ``target`` and return a normalized :class:`Sbom`."""
    return parse_cyclonedx(run_syft(target, timeout=timeout), source=str(target))


def parse_cyclonedx(stdout: str, *, source: str = ".") -> Sbom:
    """Parse a CycloneDX-JSON document into a normalized :class:`Sbom`."""
    text = stdout.strip()
    if not text:
        raise SbomError("syft produced empty output")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SbomError(f"could not parse CycloneDX JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise SbomError("unexpected CycloneDX document shape")

    components = [_component(item) for item in doc.get("components", []) if isinstance(item, dict)]
    return Sbom(
        bom_format=str(doc.get("bomFormat", "CycloneDX")),
        spec_version=str(doc.get("specVersion", "")),
        source=source,
        components=components,
    )


def _component(item: dict[str, Any]) -> SbomComponent:
    return SbomComponent(
        name=str(item.get("name", "unknown")),
        version=_opt_str(item.get("version")),
        type=str(item.get("type", "library")),
        purl=_opt_str(item.get("purl")),
        license=_first_license(item.get("licenses")),
    )


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _first_license(licenses: Any) -> str | None:
    """Extract a license id/name/expression from CycloneDX's license shapes."""
    if not isinstance(licenses, list):
        return None
    for entry in licenses:
        if not isinstance(entry, dict):
            continue
        if "expression" in entry:
            return _opt_str(entry["expression"])
        lic = entry.get("license")
        if isinstance(lic, dict):
            return _opt_str(lic.get("id") or lic.get("name"))
    return None
