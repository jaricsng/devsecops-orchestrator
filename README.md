# devsecops-orchestrator

A Python CLI that orchestrates security scanning, policy-as-code enforcement, and
SBOM generation as a CI/CD step. It is designed to be invoked inside pipelines
scaffolded by [repo-forge](https://github.com/jaricsng/repo-forge): repo-forge
handles repo scaffolding and distribution, this tool handles the
scanning / policy / reporting logic that runs inside the pipeline.

> **Status:** Phase 1 (CLI Foundation). Subcommands are stubbed — real scanning,
> policy, and SBOM logic land in later phases. See `CLAUDE.md` for the full build plan.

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

orchestrator scan .                 # run scanners against a target (stub)
orchestrator report --format markdown   # render aggregated findings (stub)
orchestrator policy-check .          # evaluate policy-as-code, gate the build (stub)
```

| Command | Purpose | Lands in |
| --- | --- | --- |
| `scan` | Run wrapped security scanners, normalize findings | Phase 2 |
| `report` | Render Markdown + SARIF reports | Phase 2 |
| `policy-check` | Checkov + OPA policy gate (non-zero exit on violation) | Phase 3 |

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
