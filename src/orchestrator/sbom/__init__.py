"""SBOM generation: syft wrapper, CycloneDX parsing, and Markdown rendering."""

from orchestrator.sbom.markdown import render_sbom_markdown
from orchestrator.sbom.models import Sbom, SbomComponent
from orchestrator.sbom.syft_runner import (
    SbomError,
    generate_sbom,
    parse_cyclonedx,
    run_syft,
    syft_available,
)

CYCLONEDX_NAME = "sbom.cyclonedx.json"
SBOM_MARKDOWN_NAME = "sbom.md"

__all__ = [
    "CYCLONEDX_NAME",
    "SBOM_MARKDOWN_NAME",
    "Sbom",
    "SbomComponent",
    "SbomError",
    "generate_sbom",
    "parse_cyclonedx",
    "render_sbom_markdown",
    "run_syft",
    "syft_available",
]
