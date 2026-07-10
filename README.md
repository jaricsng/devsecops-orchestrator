# devsecops-orchestrator

A Python CLI that orchestrates security scanning, policy-as-code enforcement, and
SBOM generation as a CI/CD step. It is designed to be invoked inside pipelines
scaffolded by [repo-forge](https://github.com/jaricsng/repo-forge): repo-forge
handles repo scaffolding and distribution, this tool handles the
scanning / policy / reporting logic that runs inside the pipeline.

> **Status:** All roadmap phases complete and published to PyPI.
> `scan`, `report`, `policy-check`, and `sbom` ship in the core
> (`devsecops-orchestrator`, **0.2.0**); `cloud-check` ships in the optional AWS
> plugin (`orchestrator-cloud-aws`, **0.1.0**). See
> [`docs/architecture.md`](docs/architecture.md) for the design and `CLAUDE.md`
> for the original build plan.

## Installation

Requires Python 3.11+.

```bash
# From a clone, for development:
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Once published (repo-forge pipelines will pin a version):
pip install devsecops-orchestrator==0.2.0
```

## Usage

```bash
orchestrator --help
orchestrator --version

# Run all available scanners against a target; writes report.md, report.sarif,
# and report.json into the output directory (default: current dir).
orchestrator scan . --output-dir ./reports

# Run a subset of scanners (repeatable --select / -s).
orchestrator scan . -s bandit -s pip-audit

# Re-render a previous scan's report.json without re-scanning.
orchestrator report --input ./reports --format markdown
orchestrator report --input ./reports --format sarif

# Evaluate policy-as-code and gate the build (non-zero exit on violation).
orchestrator policy-check .                 # gate at MEDIUM+ (default)
orchestrator policy-check . --fail-on high  # only HIGH/CRITICAL block

# Generate a CycloneDX SBOM with syft.
orchestrator sbom . -o ./reports            # sbom.cyclonedx.json + sbom.md
```

`scan` runs each wrapped tool as a subprocess and normalizes its output into a
common `Finding` model. A tool that is not installed (or crashes, or emits
unparsable output) is recorded under "scanners skipped/failed" and the scan
continues — it never aborts the whole run. Findings are written in three formats:
`report.md` (human-readable), `report.sarif` (SARIF 2.1.0 for GitHub code
scanning upload), and `report.json` (canonical machine-readable form that
`report` reloads).

| Command | Purpose | Status |
| --- | --- | --- |
| `scan` | Run wrapped security scanners, normalize findings, write reports | ✅ live |
| `report` | Re-render a saved report as Markdown or SARIF | ✅ live |
| `policy-check` | OPA + Checkov + gitleaks policy gate (non-zero exit on violation) | ✅ live |
| `sbom` | Generate a CycloneDX SBOM with syft | ✅ live |
| `cloud-check` | Live AWS drift vs. policy baseline (plugin) | ✅ via plugin |

### Policy-as-code

`policy-check` evaluates starter policies across three engines and fails the
build on violations. See [`docs/runbook.md`](docs/runbook.md) for full details.

| Policy | Engine | Severity | Checks |
| --- | --- | --- | --- |
| `required-license` | OPA/Rego | HIGH | LICENSE file at repo root |
| `branch-protection-config-present` | OPA/Rego | MEDIUM | Branch protection declared as code |
| `no-root-containers` | Checkov | HIGH | Dockerfiles set a non-root `USER` |
| `no-hardcoded-secrets` | gitleaks | HIGH | No secrets in the tree |

Requires the `opa` binary and `pip install devsecops-orchestrator[policy]`
(Checkov). A missing engine degrades its policies to non-blocking ERROR rather
than aborting the gate.

### Plugins

The core tool is provider-agnostic. Optional plugins register extra subcommands
via the `orchestrator.plugins` entry-point group — install one alongside the core
and its command appears automatically.

| Plugin | Adds | Detects |
| --- | --- | --- |
| [`orchestrator-cloud-aws`](plugins/orchestrator-cloud-aws) | `cloud-check` | Live AWS drift — resources that diverge from the IaC/policy baseline (public S3 buckets, `*:*` IAM policies), cross-referenced to the matching Checkov checks |

```bash
pip install devsecops-orchestrator orchestrator-cloud-aws
orchestrator cloud-check --region us-east-1 --fail-on high
```

Needs read-only AWS credentials at runtime (resolved via the standard boto3
chain); the plugin's own tests run entirely against `moto`, no account required.

### Wrapped scanners

| Scanner | Detects | Install |
| --- | --- | --- |
| `bandit` | Python source security issues (SAST) | `pip install .[scanners]` |
| `pip-audit` | Known-vulnerable Python dependencies | `pip install .[scanners]` |
| `semgrep` | Multi-language pattern-based SAST | `pip install .[scanners]` |
| `gitleaks` | Hardcoded secrets | binary (see gitleaks releases) |
| `trivy` | Filesystem vulns, misconfigs, secrets | binary (see trivy releases) |

## Architecture

The core is one cloud-agnostic package that normalizes every tool's output into a
common Pydantic `Finding` model; scanners and policy engines degrade gracefully
when a tool is absent; cloud checks live in optional entry-point plugins. See
[`docs/architecture.md`](docs/architecture.md) for pipeline-flow and component
diagrams and the key design choices.

## Development

```bash
pip install -e ".[dev]"
pre-commit install          # install git hooks (dogfoods our own tooling)

pytest                      # run tests with coverage
ruff check .                # lint
black --check .             # formatting
mypy                        # type-check
pre-commit run --all-files  # run every hook
```

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request and on pushes to `main`:

- **lint** — `ruff`, `black --check`, `mypy`
- **test** — `pytest` across Python 3.11, 3.12, and 3.13
- **self-scan** — dogfoods the orchestrator against its own source (bandit +
  pip-audit + SBOM) and uploads the SARIF report to GitHub code scanning
- **policy-gate** — runs `policy-check` against this repo (OPA + Checkov)
- **cloud-plugin** — lints and tests the `orchestrator-cloud-aws` plugin against
  `moto` (no real AWS)

### Releases

Both packages publish to PyPI via **trusted publishing (OIDC, no tokens)** on a
version tag:

| Package | Tag | Workflow |
| --- | --- | --- |
| `devsecops-orchestrator` | `vX.Y.Z` (e.g. `v0.2.0`) | `release.yml` |
| `orchestrator-cloud-aws` | `cloud-aws-vX.Y.Z` (e.g. `cloud-aws-v0.1.1`) | `release-plugin.yml` |

Each workflow guards that the tag matches the package version, builds, and
publishes. The distinct plugin tag prefix keeps the two release streams
independent. `orchestrator-ci.yml` is a **reusable** workflow that repo-forge
injects into scaffolded repos to run the full scan → sbom → report → policy-check
sequence.

## Branch protection

Configure the following on `main` (Settings → Branches → Branch protection rules)
so the CI gate is enforced:

- Require a pull request before merging, with at least **1 approving review**.
- Require status checks to pass before merging — select the `lint` and `test`
  jobs from the CI workflow.
- Require branches to be **up to date** before merging.
- Require **signed commits**.
- Do not allow bypassing the above (apply to administrators).

Releases use semantic versioning and are tagged on `main` (`vX.Y.Z`).

## License

Apache 2.0 — see [`LICENSE`](LICENSE). Third-party tools invoked by this
orchestrator are attributed in [`NOTICE`](NOTICE); their source is not bundled.
