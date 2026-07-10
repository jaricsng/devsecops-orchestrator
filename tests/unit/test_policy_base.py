"""Tests for the policy subprocess helper (orchestrator.policy.base)."""

from __future__ import annotations

import subprocess
from typing import Any

import pytest

from orchestrator.policy import base
from orchestrator.policy.base import PolicyError, run_process


class _FakeProc:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_run_process_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base.shutil, "which", lambda _b: None)
    with pytest.raises(PolicyError, match="not found on PATH"):
        run_process(["nope"], engine="x")


def test_run_process_success_returns_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base.shutil, "which", lambda _b: "/usr/bin/tool")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(0, stdout="hello"))
    assert run_process(["tool"], engine="x") == "hello"


def test_run_process_accepts_configured_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base.shutil, "which", lambda _b: "/usr/bin/tool")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(1, stdout="out"))
    # exit 1 is allowed when whitelisted
    assert run_process(["tool"], engine="x", ok_exit_codes=frozenset({0, 1})) == "out"


def test_run_process_unexpected_exit_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base.shutil, "which", lambda _b: "/usr/bin/tool")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(2, stderr="boom detail"))
    with pytest.raises(PolicyError, match="exited 2.*boom detail"):
        run_process(["tool"], engine="x")


def test_run_process_timeout_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base.shutil, "which", lambda _b: "/usr/bin/tool")

    def fake_run(*_a: Any, **_k: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="tool", timeout=1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(PolicyError, match="timed out"):
        run_process(["tool"], engine="x", timeout=1)
