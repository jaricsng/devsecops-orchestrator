"""Unit tests for SBOM parsing, models, and Markdown rendering."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from orchestrator.sbom import (
    Sbom,
    SbomComponent,
    SbomError,
    generate_sbom,
    parse_cyclonedx,
    render_sbom_markdown,
    syft_runner,
)
from tests.conftest import FIXTURES

CYCLONEDX = (FIXTURES / "syft" / "cyclonedx.json").read_text(encoding="utf-8")


# --- parsing ---------------------------------------------------------------


def test_parse_cyclonedx_components() -> None:
    sbom = parse_cyclonedx(CYCLONEDX, source="repo")
    assert sbom.bom_format == "CycloneDX"
    assert sbom.spec_version == "1.6"
    assert sbom.source == "repo"
    assert sbom.total == 4
    by_name = {c.name: c for c in sbom.components}
    assert by_name["typer"].version == "0.12.0"
    assert by_name["typer"].purl == "pkg:pypi/typer@0.12.0"


def test_license_shapes() -> None:
    by_name = {c.name: c for c in parse_cyclonedx(CYCLONEDX).components}
    assert by_name["typer"].license == "MIT"  # license.id
    assert by_name["pydantic"].license == "The MIT License"  # license.name
    assert by_name["expr-pkg"].license == "Apache-2.0 OR MIT"  # expression
    assert by_name["no-license-pkg"].license is None  # no licenses key


def test_parse_empty_output_raises() -> None:
    with pytest.raises(SbomError, match="empty output"):
        parse_cyclonedx("   ")


def test_parse_malformed_raises() -> None:
    with pytest.raises(SbomError, match="could not parse"):
        parse_cyclonedx("{ not json")


def test_parse_wrong_shape_raises() -> None:
    with pytest.raises(SbomError, match="unexpected"):
        parse_cyclonedx(json.dumps([1, 2, 3]))


def test_parse_skips_non_dict_components() -> None:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": ["nope", {"name": "ok"}]}
    sbom = parse_cyclonedx(json.dumps(doc))
    assert sbom.total == 1
    assert sbom.components[0].name == "ok"


# --- models ----------------------------------------------------------------


def test_sbom_aggregates() -> None:
    sbom = parse_cyclonedx(CYCLONEDX)
    assert sbom.counts_by_type == {"library": 3, "application": 1}
    assert sbom.licenses["MIT"] == 1
    assert sbom.licenses["(unknown)"] == 1
    ordered = sbom.sorted_components()
    assert ordered[0].type == "application"  # sorted by type first


def test_component_label() -> None:
    assert SbomComponent(name="x", version="1.0").label == "x@1.0"
    assert SbomComponent(name="x").label == "x"


# --- markdown --------------------------------------------------------------


def test_render_sbom_markdown() -> None:
    md = render_sbom_markdown(parse_cyclonedx(CYCLONEDX))
    assert md.startswith("# Software Bill of Materials")
    assert "**Components:** 4" in md
    assert "typer" in md
    assert "MIT" in md


def test_render_sbom_markdown_as_section() -> None:
    md = render_sbom_markdown(parse_cyclonedx(CYCLONEDX), as_section=True)
    assert md.startswith("## Software Bill of Materials")


def test_render_empty_sbom() -> None:
    md = render_sbom_markdown(Sbom(source="x"))
    assert "No components discovered." in md


# --- syft runner (mocked binary) ------------------------------------------


def test_generate_sbom_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(syft_runner, "syft_available", lambda: False)
    with pytest.raises(SbomError, match="not found on PATH"):
        generate_sbom(Path("."))


def test_run_syft_success(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    monkeypatch.setattr(syft_runner, "syft_available", lambda: True)

    class _Proc:
        returncode = 0
        stdout = CYCLONEDX
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Proc())
    sbom = generate_sbom(Path("."))
    assert sbom.total == 4


def test_run_syft_nonzero_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    monkeypatch.setattr(syft_runner, "syft_available", lambda: True)

    class _Proc:
        returncode = 1
        stdout = ""
        stderr = "syft: boom"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Proc())
    with pytest.raises(SbomError, match="exited 1.*boom"):
        generate_sbom(Path("."))
