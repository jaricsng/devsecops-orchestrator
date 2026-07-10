# devsecops-orchestrator — Build Spec

## Purpose

A Python CLI tool that orchestrates security scanning, policy-as-code enforcement, and SBOM generation, designed to be invoked as a CI/CD step in repositories scaffolded by **repo-forge** (Go). repo-forge handles repo scaffolding and distribution; this tool handles the scanning/policy/reporting logic that runs inside the pipeline.

## Architecture Decision

- **repo-forge stays in Go** — single static binary, fast startup, zero runtime dependency, best fit for a CLI developers invoke interactively and distribute widely.  
- **Orchestrator is Python** — the security tooling ecosystem it wraps (bandit, pip-audit, checkov) is Python-native; it runs inside CI, so startup time and binary size are non-issues; faster iteration on scanning/reporting logic.  
- Integration point: repo-forge's generated GitHub Actions workflow includes a step that `pip install`s and invokes this orchestrator.

## Tech Stack

- **CLI framework:** Typer (type-hint driven, modern successor to Click)  
- **Data models:** Pydantic v2 (normalize findings across tools)  
- **Testing:** pytest, pytest-cov, hypothesis (property-based for parsers)  
- **Linting/formatting:** ruff, black, mypy  
- **Packaging:** pyproject.toml (PEP 621), built with `hatchling` or `uv`  
- **Security wrapped tools:** bandit, pip-audit, gitleaks, trivy, semgrep, checkov, syft

## Repository Structure

devsecops-orchestrator/

├── src/orchestrator/

│   ├── cli.py                 \# Typer app entrypoint

│   ├── models/                \# Pydantic finding/report schemas

│   ├── scanners/               \# One module per wrapped tool

│   │   ├── bandit\_scanner.py

│   │   ├── pip\_audit\_scanner.py

│   │   ├── gitleaks\_scanner.py

│   │   ├── trivy\_scanner.py

│   │   └── semgrep\_scanner.py

│   ├── policy/                 \# OPA/Checkov integration

│   ├── sbom/                   \# syft wrapper \+ SBOM merge logic

│   ├── report/                 \# Markdown \+ SARIF generators

│   └── cloud/                  \# boto3 live-state cross-reference

├── tests/

│   ├── unit/

│   ├── integration/

│   └── fixtures/                \# sample tool outputs for parser tests

├── .github/workflows/           \# CI: lint, test, self-scan (dogfooding)

├── docs/

│   ├── user-guide.md

│   └── runbook.md

├── pyproject.toml

├── LICENSE

└── README.md

## Phases

### Phase 1 — CLI Foundation

**Goal:** Working `orchestrator` command with subcommands, no real scanning yet.

- Typer app with `scan`, `report`, `policy-check` subcommands (stubbed)  
- pyproject.toml with dependency groups (`dev`, `test`)  
- pre-commit config: ruff, black, mypy, gitleaks (dogfood your own tool)  
- GitHub Actions: lint \+ test on PR, branch protection notes in README  
- **Acceptance:** `orchestrator --help` works; `pytest` passes on stub tests; pre-commit hooks installed and passing

### Phase 2 — Security Scanning Orchestration

**Goal:** Real scanners producing normalized findings.

- Pydantic `Finding` model: tool, severity, file, line, rule\_id, message  
- Wrap bandit, pip-audit, gitleaks, trivy, semgrep as subprocess calls parsing JSON output  
- Aggregate into single `ScanReport` (list of `Finding`)  
- Generate Markdown report \+ SARIF (for GitHub code scanning upload)  
- **Acceptance:** `orchestrator scan .` runs all 5 tools, produces `report.md` and `report.sarif`; unit tests cover each parser with fixture data (malformed/empty output included)

### Phase 3 — Policy-as-Code

**Goal:** Pipeline gate that fails builds on policy violations.

- Checkov integration for IaC (Python-native, no external binary needed)  
- OPA integration via subprocess (`opa eval`) for custom Rego policies  
- Write 3–5 starter policies: no hardcoded secrets, no root containers, required LICENSE file, branch protection config present  
- `orchestrator policy-check` returns non-zero exit on violation (CI gate)  
- **Acceptance:** policy violations correctly fail the command; passing repo returns 0; policies are documented in docs/runbook.md

### Phase 4 — Cloud/Infra Cross-Reference

**Goal:** Compare live cloud state against IaC policy baseline.

- boto3 client wrapper (start with S3 \+ IAM as highest-value checks)  
- Cross-reference live resource config against Checkov policy results  
- Flag drift (e.g., bucket is public in AWS but IaC says private)  
- **Acceptance:** `orchestrator cloud-check` reports drift findings; mocked with `moto` in tests (no real AWS calls in CI)

### Phase 5 — SBOM \+ Full Integration

**Goal:** Complete pipeline artifact, wired into repo-forge-generated workflows.

- Wrap syft for SBOM generation (CycloneDX or SPDX format)  
- Merge SBOM into final report alongside scan \+ policy results  
- Publish reusable GitHub Actions workflow (`orchestrator-ci.yml`) that repo-forge injects into scaffolded repos  
- End-to-end test: run full pipeline against a sample repo fixture  
- **Acceptance:** full `orchestrator scan && orchestrator policy-check && orchestrator sbom` sequence runs clean in CI; reusable workflow YAML validated

## Testing Strategy (applies across all phases)

- **Unit:** every scanner/parser, policy evaluator, report generator  
- **Integration:** full CLI invocations against fixture repos (clean \+ intentionally vulnerable)  
- **Security self-test:** the tool scans itself in CI (dogfooding)  
- **Coverage target:** 85%+ (pytest-cov, enforced in CI)

## Documentation Requirements

- `docs/user-guide.md` — how to install, configure, run each subcommand  
- `docs/runbook.md` — operational: what to do when a scan fails, how to add a new scanner, how to update policies  
- Mermaid diagrams for architecture flow, kept in `docs/` and referenced from README — update diagrams in the same PR as any structural code change

## Governance / Legal

- LICENSE: Apache 2.0 (or match repo-forge's license for consistency)  
- Third-party tool attribution in NOTICE file (bandit, checkov, syft, etc. are separate OSS projects — do not bundle their code, invoke as subprocess/library)  
- Branch protection: require PR review, passing CI, up-to-date branch before merge  
- Signed commits / version tagging: semantic versioning, tag on release

## Resolved Decisions

**License:** Apache 2.0 — explicit patent grant, appropriate for potential vendor/bank evaluation. Match repo-forge's license for consistency across the toolchain.

**Phase 4 scope:** Deferred and restructured as an optional plugin, not core. Core ships as Phases 1–3 \+ 5\. Cloud cross-reference becomes a separate package (`orchestrator-cloud-aws`) so the base tool stays cloud-agnostic and repos on GCP/Azure/on-prem aren't carrying unused AWS dependencies. Additional cloud provider plugins can follow the same pattern later.

**Packaging:** PyPI, pinned semantic version. Publish to TestPyPI first during Phase 1 to validate packaging mechanics, promote to production PyPI once Phase 1 stabilizes. repo-forge's generated CI installs via `pip install devsecops-orchestrator==X.Y.Z`.

**Action before Phase 1 starts:** confirm `devsecops-orchestrator` is available as a PyPI package name; if taken, settle on an alternate name before scaffolding begins so pyproject.toml, imports, and docs don't need a rename mid-build.  
