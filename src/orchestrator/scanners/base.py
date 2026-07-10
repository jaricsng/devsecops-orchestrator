"""Base class and shared plumbing for subprocess-backed scanners.

Each concrete scanner wraps one external CLI tool. The base class handles the
messy, common parts — locating the binary, running it, tolerating the non-zero
exit codes that scanners use to signal "findings present", and guarding JSON
parsing — so individual scanners only implement:

* ``name`` / ``command`` metadata, and
* :meth:`Scanner.parse`, which turns already-decoded JSON into ``Finding`` objects.

A scanner that cannot run (binary missing, crash, unparsable output) raises
:class:`ScannerError`; the orchestrator records it under ``tools_failed`` and
keeps going rather than aborting the whole scan.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from orchestrator.models import Finding


class ScannerError(RuntimeError):
    """Raised when a scanner cannot produce results (missing tool, crash, bad output)."""


class Scanner(ABC):
    """Abstract subprocess scanner.

    Subclasses set :attr:`name` and :attr:`binary`, implement :meth:`build_args`
    to construct the command line for a target, and implement :meth:`parse` to
    normalize the tool's JSON output into findings.
    """

    #: Short, stable identifier recorded on every Finding (e.g. ``"bandit"``).
    name: str
    #: Executable name looked up on PATH (defaults to :attr:`name`).
    binary: str = ""
    #: Exit codes that mean "ran fine" — many scanners return non-zero when they
    #: find issues. Subclasses widen this as needed.
    ok_exit_codes: frozenset[int] = frozenset({0})

    def __init__(self, *, timeout: int = 300) -> None:
        self.timeout = timeout
        if not self.binary:
            self.binary = self.name

    # --- subclass hooks -------------------------------------------------

    @abstractmethod
    def build_args(self, target: Path) -> list[str]:
        """Return the full argv (including the binary) to scan ``target``."""

    @abstractmethod
    def parse(self, payload: Any, target: Path) -> list[Finding]:
        """Convert decoded JSON ``payload`` into normalized findings."""

    # --- shared behavior ------------------------------------------------

    def is_available(self) -> bool:
        """True when the tool's binary is resolvable on PATH."""
        return shutil.which(self.binary) is not None

    def run(self, target: Path) -> list[Finding]:
        """Execute the scanner against ``target`` and return normalized findings.

        Raises :class:`ScannerError` for any condition that prevents producing
        results: missing binary, timeout, unexpected exit code, or output that is
        not the JSON we expect.
        """
        if not self.is_available():
            raise ScannerError(f"{self.name}: binary '{self.binary}' not found on PATH")

        args = self.build_args(target)
        try:
            proc = subprocess.run(  # noqa: S603 - args built from trusted scanner config
                args,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(f"{self.name}: timed out after {self.timeout}s") from exc
        except OSError as exc:  # pragma: no cover - defensive; is_available guards most cases
            raise ScannerError(f"{self.name}: failed to execute: {exc}") from exc

        if proc.returncode not in self.ok_exit_codes:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise ScannerError(
                f"{self.name}: exited {proc.returncode}"
                + (f": {detail.splitlines()[-1]}" if detail else "")
            )

        payload = self._decode(proc.stdout)
        return self.parse(payload, target)

    def _decode(self, stdout: str) -> Any:
        """Parse ``stdout`` as JSON, treating empty output as an empty object."""
        text = stdout.strip()
        if not text:
            return {}
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ScannerError(f"{self.name}: could not parse JSON output: {exc}") from exc

    @staticmethod
    def _line_number(value: Any) -> int | None:
        """Coerce a value to a 1-based line number, dropping zero/negative/non-numeric."""
        try:
            n = int(value)
        except (TypeError, ValueError):
            return None
        return n if n >= 1 else None

    @staticmethod
    def _relativize(path: str | None, target: Path) -> str | None:
        """Best-effort conversion of an absolute path to one relative to ``target``.

        Falls back to the original string if it is outside the target tree or not
        a real path, so findings always retain *some* locator.
        """
        if not path:
            return None
        candidate = Path(path)
        root = target if target.is_dir() else target.parent
        try:
            return str(candidate.resolve().relative_to(root.resolve()))
        except (ValueError, OSError):
            return path
