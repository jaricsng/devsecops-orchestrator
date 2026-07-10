"""Normalized finding and report schemas shared across all scanners.

Every wrapped tool emits its own JSON shape; scanners translate those into the
common :class:`Finding` model so the report and policy layers can work against a
single vocabulary.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Normalized severity ladder.

    Tool-specific levels are mapped onto these five values by each scanner.
    Ordering is meaningful (see :attr:`rank`) so reports can sort worst-first and
    policy gates can threshold (e.g. "fail on HIGH or above").
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher = more severe. Useful for sorting and thresholding."""
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]

    @classmethod
    def from_str(cls, value: str | None, default: Severity | None = None) -> Severity:
        """Best-effort coercion of a tool's severity string onto the ladder.

        Unknown or missing values fall back to ``default`` (MEDIUM when not
        given) rather than raising, so a single odd record never aborts a scan.
        """
        default = default or cls.MEDIUM
        if value is None:
            return default
        normalized = value.strip().lower()
        aliases = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "error": cls.HIGH,
            "moderate": cls.MEDIUM,
            "medium": cls.MEDIUM,
            "warning": cls.MEDIUM,
            "low": cls.LOW,
            "minor": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
            "note": cls.INFO,
            "unknown": default,
            "": default,
        }
        return aliases.get(normalized, default)


class Finding(BaseModel):
    """A single normalized security finding from any wrapped tool."""

    model_config = ConfigDict(frozen=True)

    tool: str = Field(description="Name of the scanner that produced this finding.")
    severity: Severity = Field(description="Normalized severity.")
    rule_id: str = Field(description="Tool-specific rule / check identifier.")
    message: str = Field(description="Human-readable description of the finding.")
    file: str | None = Field(
        default=None, description="Path to the affected file, relative to the scan root."
    )
    line: int | None = Field(default=None, ge=1, description="1-based line number, if known.")

    @property
    def location(self) -> str:
        """Compact ``file:line`` label, or ``<none>`` when unlocated."""
        if self.file is None:
            return "<none>"
        if self.line is None:
            return self.file
        return f"{self.file}:{self.line}"


class ScanReport(BaseModel):
    """Aggregated result of running one or more scanners."""

    findings: list[Finding] = Field(default_factory=list)
    target: str = Field(default=".", description="Root path that was scanned.")
    tools_run: list[str] = Field(
        default_factory=list, description="Scanners that executed (regardless of findings)."
    )
    tools_failed: list[str] = Field(
        default_factory=list,
        description="Scanners that could not run (not installed, crashed, unparsable output).",
    )
    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when the report was assembled.",
    )

    @property
    def counts_by_severity(self) -> dict[Severity, int]:
        """Number of findings at each severity (all levels present, zeros included)."""
        tally: Counter[Severity] = Counter(f.severity for f in self.findings)
        return {sev: tally.get(sev, 0) for sev in Severity}

    @property
    def total(self) -> int:
        return len(self.findings)

    def sorted_findings(self) -> list[Finding]:
        """Findings ordered worst-first, then by tool and location for stability."""
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.tool, f.file or "", f.line or 0, f.rule_id),
        )

    def max_severity(self) -> Severity | None:
        """Highest severity present, or ``None`` when there are no findings."""
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)
