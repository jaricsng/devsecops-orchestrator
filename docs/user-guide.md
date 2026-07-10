# User Guide

How to install, configure, and run devsecops-orchestrator.

## Installation

Requires Python 3.11+.

```bash
# Base install (CLI + core scanning/report/policy logic):
pip install devsecops-orchestrator

# With the Python-native scanners (bandit, pip-audit, semgrep):
pip install "devsecops-orchestrator[scanners]"

# With the Python-native policy engine (Checkov):
pip install "devsecops-orchestrator[policy]"

# Everything a full pipeline needs, pinned (as repo-forge generates):
pip install "devsecops-orchestrator[scanners,policy]==0.1.0"
```

### External binaries

Some tools are not Python packages and must be on `PATH`:

| Binary | Used by | Install |
| --- | --- | --- |
| `gitleaks` | `scan`, `no-hardcoded-secrets` policy | https://github.com/gitleaks/gitleaks/releases |
| `trivy` | `scan` | https://github.com/aquasecurity/trivy/releases |
| `opa` | `policy-check` (Rego policies) | https://www.openpolicyagent.org/docs/latest/#running-opa |
| `syft` | `sbom` | https://github.com/anchore/syft/releases |

Any missing tool degrades gracefully: scanners are reported as skipped, policy
engines report a non-blocking ERROR, and only `sbom` hard-fails without `syft`.

## Commands

### `scan`

Runs the configured scanners and writes `report.md`, `report.sarif`, and
`report.json`.

```bash
orchestrator scan .                         # scan the current directory
orchestrator scan ./service -o ./reports    # write reports elsewhere
orchestrator scan . -s bandit -s trivy      # only specific scanners
orchestrator scan . --timeout 600           # per-scanner timeout (seconds)
```

`scan` is reporting-only and always exits 0. Use `policy-check` to gate a build.

### `report`

Re-renders a previously produced `report.json` without re-scanning. Merges the
SBOM summary when `sbom.cyclonedx.json` is present in the input directory.

```bash
orchestrator report --input ./reports --format markdown
orchestrator report --input ./reports --format sarif
```

### `policy-check`

Evaluates policy-as-code and gates the build (non-zero exit on violation).

```bash
orchestrator policy-check .                  # gate at MEDIUM+ (default)
orchestrator policy-check . --fail-on high   # only HIGH/CRITICAL block
orchestrator policy-check . --strict         # also fail on unevaluable policies
orchestrator policy-check . -o ./reports     # also write policy-report.md
```

See [`runbook.md`](runbook.md) for the policy catalog and exit-code semantics.

### `sbom`

Generates a CycloneDX SBOM with syft.

```bash
orchestrator sbom . -o ./reports     # writes sbom.cyclonedx.json + sbom.md
```

## Plugins

The core tool is provider-agnostic; optional plugins add subcommands via the
`orchestrator.plugins` entry-point group. Installing one alongside the core makes
its command appear automatically.

### `orchestrator-cloud-aws` → `cloud-check`

```bash
pip install orchestrator-cloud-aws
orchestrator cloud-check --region us-east-1 --fail-on high
orchestrator cloud-check -o ./reports     # also write cloud-report.md
```

Compares live AWS configuration against the policy baseline and flags **drift**
(public S3 buckets, `*:*` IAM policies), each cross-referenced to the Checkov
check that guards the same thing on the IaC side. Exits non-zero on drift at or
above `--fail-on`. Needs read-only AWS credentials at runtime; no credentials are
needed to develop or test it (its tests use `moto`).

## CI integration

Repos scaffolded by repo-forge get a caller workflow that references the reusable
pipeline in this project:

```yaml
jobs:
  security:
    uses: jaricsng/devsecops-orchestrator/.github/workflows/orchestrator-ci.yml@v0.1.0
    with:
      orchestrator-version: "0.1.0"
      fail-on: high
```

That pipeline installs the orchestrator plus the external binaries, runs
`scan → sbom → report → policy-check`, uploads the SARIF report to GitHub code
scanning, and publishes the reports and SBOM as build artifacts.
