"""AWS cloud-drift cross-reference plugin for devsecops-orchestrator.

Compares live AWS resource configuration (via boto3) against the security
baseline that Checkov enforces on infrastructure-as-code, flagging drift — cases
where the running cloud diverges from what the IaC/policy declares.
"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("orchestrator-cloud-aws")
except PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "0.0.0.dev0"

__all__ = ["__version__"]
