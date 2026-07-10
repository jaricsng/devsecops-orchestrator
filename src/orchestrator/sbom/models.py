"""Schemas for the software bill of materials (SBOM).

We keep a small normalized view of the CycloneDX document syft produces — enough
to summarize components and licenses in reports — while preserving the raw
document for downstream tooling.
"""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel, ConfigDict, Field


class SbomComponent(BaseModel):
    """A single package/component in the bill of materials."""

    model_config = ConfigDict(frozen=True)

    name: str
    version: str | None = None
    type: str = Field(default="library", description="CycloneDX component type.")
    purl: str | None = Field(default=None, description="Package URL, if present.")
    license: str | None = Field(default=None, description="Best-effort license identifier.")

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


class Sbom(BaseModel):
    """Normalized SBOM: metadata plus the component list."""

    bom_format: str = Field(default="CycloneDX")
    spec_version: str = Field(default="")
    source: str = Field(default=".", description="Target the SBOM was generated from.")
    tool: str = Field(default="syft")
    components: list[SbomComponent] = Field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.components)

    @property
    def counts_by_type(self) -> dict[str, int]:
        return dict(Counter(c.type for c in self.components))

    @property
    def licenses(self) -> dict[str, int]:
        """Component counts per license, using '(unknown)' when unset."""
        return dict(Counter(c.license or "(unknown)" for c in self.components))

    def sorted_components(self) -> list[SbomComponent]:
        return sorted(self.components, key=lambda c: (c.type, c.name.lower(), c.version or ""))
