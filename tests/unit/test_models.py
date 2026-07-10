"""Unit tests for the normalized Finding / ScanReport models."""

from __future__ import annotations

import pytest

from orchestrator.models import Finding, ScanReport, Severity


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("CRITICAL", Severity.CRITICAL),
        ("High", Severity.HIGH),
        ("error", Severity.HIGH),
        ("moderate", Severity.MEDIUM),
        ("warning", Severity.MEDIUM),
        ("low", Severity.LOW),
        ("informational", Severity.INFO),
        ("note", Severity.INFO),
    ],
)
def test_from_str_known_aliases(raw: str, expected: Severity) -> None:
    assert Severity.from_str(raw) is expected


def test_from_str_unknown_and_none_use_default() -> None:
    assert Severity.from_str("banana") is Severity.MEDIUM
    assert Severity.from_str(None) is Severity.MEDIUM
    assert Severity.from_str(None, default=Severity.HIGH) is Severity.HIGH
    assert Severity.from_str("", default=Severity.LOW) is Severity.LOW


def test_severity_rank_ordering() -> None:
    ranks = [
        s.rank
        for s in (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    ]
    assert ranks == sorted(ranks)
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank


def test_finding_location_variants() -> None:
    assert Finding(tool="t", severity=Severity.LOW, rule_id="R", message="m").location == "<none>"
    assert (
        Finding(tool="t", severity=Severity.LOW, rule_id="R", message="m", file="a.py").location
        == "a.py"
    )
    located = Finding(
        tool="t", severity=Severity.LOW, rule_id="R", message="m", file="a.py", line=9
    )
    assert located.location == "a.py:9"


def test_finding_rejects_nonpositive_line() -> None:
    with pytest.raises(ValueError):
        Finding(tool="t", severity=Severity.LOW, rule_id="R", message="m", line=0)


def test_finding_is_frozen() -> None:
    f = Finding(tool="t", severity=Severity.LOW, rule_id="R", message="m")
    with pytest.raises(ValueError):
        f.tool = "other"  # type: ignore[misc]


def _report() -> ScanReport:
    return ScanReport(
        findings=[
            Finding(
                tool="bandit",
                severity=Severity.LOW,
                rule_id="B101",
                message="a",
                file="z.py",
                line=2,
            ),
            Finding(
                tool="trivy",
                severity=Severity.CRITICAL,
                rule_id="CVE-1",
                message="b",
                file="a.py",
                line=1,
            ),
            Finding(tool="semgrep", severity=Severity.MEDIUM, rule_id="S1", message="c"),
        ],
        tools_run=["bandit", "trivy", "semgrep"],
    )


def test_counts_by_severity_includes_all_levels() -> None:
    counts = _report().counts_by_severity
    assert set(counts) == set(Severity)
    assert counts[Severity.CRITICAL] == 1
    assert counts[Severity.LOW] == 1
    assert counts[Severity.HIGH] == 0


def test_sorted_findings_is_worst_first() -> None:
    ordered = _report().sorted_findings()
    assert [f.severity for f in ordered][0] is Severity.CRITICAL
    assert [f.severity for f in ordered][-1] is Severity.LOW


def test_total_and_max_severity() -> None:
    report = _report()
    assert report.total == 3
    assert report.max_severity() is Severity.CRITICAL
    assert ScanReport().max_severity() is None
    assert ScanReport().total == 0
