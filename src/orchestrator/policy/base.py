"""Shared plumbing for policy engines that shell out to external binaries."""

from __future__ import annotations

import shutil
import subprocess


class PolicyError(RuntimeError):
    """Raised when a policy engine cannot evaluate (missing binary, crash, bad output)."""


def binary_available(binary: str) -> bool:
    """True when ``binary`` is resolvable on PATH."""
    return shutil.which(binary) is not None


def run_process(
    args: list[str],
    *,
    stdin: str | None = None,
    timeout: int = 120,
    ok_exit_codes: frozenset[int] = frozenset({0}),
    engine: str,
) -> str:
    """Run ``args``, returning stdout, raising :class:`PolicyError` on any failure."""
    if not binary_available(args[0]):
        raise PolicyError(f"{engine}: binary '{args[0]}' not found on PATH")
    try:
        proc = subprocess.run(  # noqa: S603 - args built from trusted policy config
            args,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise PolicyError(f"{engine}: timed out after {timeout}s") from exc
    except OSError as exc:  # pragma: no cover - defensive
        raise PolicyError(f"{engine}: failed to execute: {exc}") from exc

    if proc.returncode not in ok_exit_codes:
        detail = (proc.stderr or proc.stdout or "").strip()
        last = detail.splitlines()[-1] if detail else ""
        raise PolicyError(f"{engine}: exited {proc.returncode}" + (f": {last}" if last else ""))
    return proc.stdout
