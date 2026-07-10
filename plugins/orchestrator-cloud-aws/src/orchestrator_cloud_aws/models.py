"""Schemas for cloud drift findings.

A :class:`DriftFinding` records a place where live AWS configuration diverges
from the security baseline. Each finding names the Checkov check it corresponds
to, making the cross-reference explicit: Checkov guards the IaC, this guards the
running resource, and a mismatch is drift.
"""

from __future__ import annotations

from collections import Counter

from orchestrator.models import Severity
from pydantic import BaseModel, ConfigDict, Field


class DriftFinding(BaseModel):
    """One live-vs-baseline discrepancy for an AWS resource."""

    model_config = ConfigDict(frozen=True)

    service: str = Field(description="AWS service, e.g. 's3' or 'iam'.")
    resource_type: str = Field(description="Resource kind, e.g. 'bucket' or 'policy'.")
    resource_id: str = Field(description="Resource name or ARN.")
    check_id: str = Field(description="Plugin check id, e.g. 's3-bucket-public'.")
    checkov_id: str | None = Field(
        default=None, description="The Checkov check this cross-references (IaC side)."
    )
    severity: Severity = Field(default=Severity.MEDIUM)
    expected: str = Field(default="", description="What the baseline/IaC expects.")
    actual: str = Field(default="", description="What live AWS actually reports.")
    message: str = Field(default="")

    @property
    def location(self) -> str:
        return f"{self.service}:{self.resource_type}/{self.resource_id}"


class DriftReport(BaseModel):
    """Aggregated drift across all cloud checks."""

    findings: list[DriftFinding] = Field(default_factory=list)
    account: str | None = Field(default=None, description="AWS account id, if resolved.")
    region: str | None = Field(default=None)
    checks_run: list[str] = Field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def counts_by_severity(self) -> dict[Severity, int]:
        tally: Counter[Severity] = Counter(f.severity for f in self.findings)
        return {sev: tally.get(sev, 0) for sev in Severity}

    def sorted_findings(self) -> list[DriftFinding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.service, f.resource_type, f.resource_id),
        )

    def has_blocking_drift(self, fail_on: Severity = Severity.MEDIUM) -> bool:
        return any(f.severity.rank >= fail_on.rank for f in self.findings)

    def exit_code(self, fail_on: Severity = Severity.MEDIUM) -> int:
        return 1 if self.has_blocking_drift(fail_on) else 0
