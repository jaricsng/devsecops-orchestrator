# Architecture

devsecops-orchestrator is a Python CLI that runs as a CI/CD step. It wraps
several security tools behind a single command surface, normalizes their output
into a common model, and produces reports plus a policy gate. Cloud-specific
checks live in optional plugins so the core stays provider-agnostic.

## Pipeline flow

How the subcommands run inside a pipeline (the reusable `orchestrator-ci.yml`
workflow wires these together):

```mermaid
flowchart LR
    dev["Developer push / PR"] --> ci["CI: orchestrator-ci.yml<br/>(installs core + tools)"]
    ci --> scan["orchestrator scan"]
    ci --> sbom["orchestrator sbom"]
    ci --> policy["orchestrator policy-check --fail-on"]

    scan --> reportjson["report.json / report.md"]
    scan --> sarif["report.sarif"]
    sbom --> cyclonedx["sbom.cyclonedx.json"]

    reportjson --> report["orchestrator report<br/>(merge findings + SBOM)"]
    cyclonedx --> report
    sarif --> ghscan["GitHub code scanning"]

    policy -->|"violation >= threshold"| fail["Build fails (exit 1)"]
    policy -->|"clean"| pass["Build passes (exit 0)"]
```

- **`scan`** is reporting-only (always exits 0). It runs each scanner as a
  subprocess and normalizes output into a common `Finding` model; a missing or
  broken tool is recorded under `tools_failed` and never aborts the run.
- **`policy-check`** is the gate: it exits non-zero when a violation meets the
  `--fail-on` severity threshold.
- **`sbom`** wraps syft to emit CycloneDX; **`report`** merges the saved scan
  findings and the SBOM into one Markdown document.

## Component architecture

The core is one installable package (`devsecops-orchestrator`) with no cloud
dependencies. Plugins register extra subcommands through the
`orchestrator.plugins` entry-point group.

```mermaid
flowchart TB
    cli["cli.py — Typer app<br/>scan | report | policy-check | sbom"]

    subgraph core["devsecops-orchestrator (core, cloud-agnostic)"]
        cli
        scanners["scanners/<br/>bandit, pip-audit, gitleaks, trivy, semgrep"]
        policy["policy/<br/>OPA/Rego, Checkov, gitleaks"]
        sbommod["sbom/<br/>syft to CycloneDX"]
        reportmod["report/<br/>Markdown + SARIF"]
        models["models/<br/>Finding, ScanReport, Severity (Pydantic)"]
    end

    cli --> scanners
    cli --> policy
    cli --> sbommod
    cli --> reportmod
    scanners --> models
    policy --> models

    cli -. "orchestrator.plugins entry points" .-> plugin

    subgraph plugin["orchestrator-cloud-aws (separate package)"]
        cloudcheck["cloud-check — boto3 live-state drift<br/>S3 public, IAM wildcard"]
    end
```

### Key design choices

- **Normalized findings.** Every scanner translates its native JSON into a
  frozen Pydantic `Finding` (tool, severity, rule_id, message, file, line), so
  the report and policy layers speak one vocabulary. Severities are coerced onto
  a five-level ladder (`critical…info`) for sorting and thresholding.
- **Graceful degradation.** Subprocess-backed scanners and policy engines treat
  a missing binary / crash / unparsable output as a recorded failure (scanners →
  `tools_failed`; policies → non-blocking `ERROR`), never a hard stop — except
  `sbom`, which cannot produce output without syft and so exits 2.
- **Policy as cross-reference.** `policy-check` runs OPA/Rego over a repo-facts
  document, Checkov over IaC, and gitleaks for secrets. The AWS plugin extends
  the same idea to *live* state: each drift check names the Checkov check it
  mirrors, so "live diverges from the IaC baseline" is explicit.
- **Plugins over a provider matrix.** The core carries no `boto3`. Installing
  `orchestrator-cloud-aws` adds `cloud-check` automatically via entry points;
  other providers can follow the same pattern without bloating the core.

## Repository layout

```
src/orchestrator/          # core package
  cli.py                   # Typer app + entry-point plugin loader
  models/                  # Finding / ScanReport / Severity
  scanners/                # one module per wrapped scanner + Scanner base
  policy/                  # OPA/Checkov/secrets engines + rego/ bundle
  sbom/                    # syft wrapper + CycloneDX parsing
  report/                  # Markdown + SARIF generators + writer
plugins/
  orchestrator-cloud-aws/  # separately-distributed AWS drift plugin
.github/workflows/
  ci.yml                   # lint, test, self-scan, policy-gate, cloud-plugin
  orchestrator-ci.yml      # reusable pipeline injected into scaffolded repos
  release.yml              # core → PyPI on v* tags (trusted publishing)
  release-plugin.yml       # plugin → PyPI on cloud-aws-v* tags
docs/                      # this file, user-guide, runbook
```

> Keep these diagrams in sync with structural changes — update them in the same
> PR as any change to the module layout or command surface.
