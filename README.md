# devsecops-orchestrator

A Python CLI that orchestrates security scanning, policy-as-code enforcement, and
SBOM generation as a CI/CD step. It is designed to be invoked inside pipelines
scaffolded by [repo-forge](https://github.com/jaricsng/repo-forge): repo-forge
handles repo scaffolding and distribution, this tool handles the
scanning / policy / reporting logic that runs inside the pipeline.

> **Status:** Phase 2 (Security Scanning). `scan` and `report` are live; real
> policy (`policy-check`) and SBOM logic land in later phases. See `CLAUDE.md`
> for the full build plan.

## Installation

Requires Python 3.11+.

```bash
# From a clone, for development:
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Once published (repo-forge pipelines will pin a version):
pip install devsecops-orchestrator==0.1.0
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

orchestrator policy-check .          # evaluate policy-as-code, gate the build (stub)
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
| `policy-check` | Checkov + OPA policy gate (non-zero exit on violation) | Phase 3 |

### Wrapped scanners

| Scanner | Detects | Install |
| --- | --- | --- |
| `bandit` | Python source security issues (SAST) | `pip install .[scanners]` |
| `pip-audit` | Known-vulnerable Python dependencies | `pip install .[scanners]` |
| `semgrep` | Multi-language pattern-based SAST | `pip install .[scanners]` |
| `gitleaks` | Hardcoded secrets | binary (see gitleaks releases) |
| `trivy` | Filesystem vulns, misconfigs, secrets | binary (see trivy releases) |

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
  pip-audit) and uploads the SARIF report to GitHub code scanning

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
