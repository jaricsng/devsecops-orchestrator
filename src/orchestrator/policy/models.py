"""Schemas for policy-as-code evaluation results.

Policy evaluation is distinct from scanning: instead of a flat list of findings,
each policy yields a pass/fail (or error) verdict. :class:`PolicyReport`
aggregates those verdicts and decides the process exit code that gates a build.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from orchestrator.models import Severity


class PolicyStatus(StrEnum):
    """Outcome of evaluating a single policy against a target."""

    PASS = "pass"
    FAIL = "fail"
    #: The policy could not be evaluated (e.g. required engine/binary missing).
    ERROR = "error"


class PolicyResult(BaseModel):
    """Verdict for one policy (or one violating resource within a policy)."""

    model_config = ConfigDict(frozen=True)

    policy_id: str = Field(description="Stable policy identifier, e.g. 'required-license'.")
    name: str = Field(description="Human-readable policy name.")
    status: PolicyStatus
    severity: Severity = Field(
        default=Severity.MEDIUM, description="Severity applied when the policy fails."
    )
    engine: str = Field(default="native", description="Engine that evaluated it (opa/checkov/...).")
    resource: str | None = Field(
        default=None, description="Resource/file the verdict applies to, if any."
    )
    message: str = Field(default="", description="Explanation of the verdict.")
    remediation: str | None = Field(default=None, description="How to fix a failure.")

    @property
    def failed(self) -> bool:
        return self.status is PolicyStatus.FAIL

    @property
    def errored(self) -> bool:
        return self.status is PolicyStatus.ERROR


class PolicyReport(BaseModel):
    """Aggregated policy evaluation across engines."""

    results: list[PolicyResult] = Field(default_factory=list)
    target: str = Field(default=".")

    @property
    def failures(self) -> list[PolicyResult]:
        return [r for r in self.results if r.failed]

    @property
    def errors(self) -> list[PolicyResult]:
        return [r for r in self.results if r.errored]

    @property
    def passed(self) -> list[PolicyResult]:
        return [r for r in self.results if r.status is PolicyStatus.PASS]

    def has_blocking_failures(self, fail_on: Severity = Severity.MEDIUM) -> bool:
        """True when any failure is at or above the ``fail_on`` severity."""
        return any(r.severity.rank >= fail_on.rank for r in self.failures)

    def exit_code(self, fail_on: Severity = Severity.MEDIUM, *, strict_errors: bool = False) -> int:
        """Process exit code for the gate.

        Returns ``1`` when a failure meets the ``fail_on`` threshold. When
        ``strict_errors`` is set, unevaluable policies (ERROR) also fail the gate;
        otherwise they are reported but non-blocking.
        """
        if self.has_blocking_failures(fail_on):
            return 1
        if strict_errors and self.errors:
            return 1
        return 0
