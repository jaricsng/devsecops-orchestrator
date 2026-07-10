"""Gather repository facts used as the ``input`` document for OPA policies.

Rather than teaching Rego to walk the filesystem, we collect a small, explicit
facts document in Python and hand it to ``opa eval`` as JSON input. This keeps
the policies declarative and the fact-gathering testable.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

LICENSE_NAMES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING")

#: Files that declare branch protection as code (checked in repo order).
BRANCH_PROTECTION_FILES = (
    ".github/settings.yml",
    ".github/settings.yaml",
    ".github/branch-protection.yml",
    ".github/branch-protection.yaml",
    ".github/branch-protection.json",
)


def _repo_root(target: Path) -> Path:
    return target if target.is_dir() else target.parent


def find_license(target: Path) -> str | None:
    """Return the repo-relative path of a LICENSE file, or ``None``."""
    root = _repo_root(target)
    for name in LICENSE_NAMES:
        if (root / name).is_file():
            return name
    return None


def find_branch_protection_config(target: Path) -> str | None:
    """Return the repo-relative path of a branch-protection config, or ``None``.

    For the Probot ``settings.yml`` format we additionally require a ``branches``
    key, since the file also carries unrelated repo settings.
    """
    root = _repo_root(target)
    for rel in BRANCH_PROTECTION_FILES:
        path = root / rel
        if not path.is_file():
            continue
        if path.name.startswith("settings.") and "branches" not in path.read_text(
            encoding="utf-8", errors="ignore"
        ):
            continue
        return rel
    return None


def gather_facts(target: Path) -> dict[str, Any]:
    """Build the OPA input document describing ``target``."""
    license_path = find_license(target)
    protection_path = find_branch_protection_config(target)
    return {
        "license": {"present": license_path is not None, "path": license_path},
        "branch_protection": {
            "declared": protection_path is not None,
            "source": protection_path,
        },
    }
