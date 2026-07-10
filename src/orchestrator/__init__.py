"""devsecops-orchestrator: security scanning, policy-as-code, and SBOM orchestration."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("devsecops-orchestrator")
except PackageNotFoundError:  # pragma: no cover - only when running from a source tree
    __version__ = "0.0.0.dev0"

__all__ = ["__version__"]
