# Operations Runbook

Operational guidance for running and extending devsecops-orchestrator.

## Commands at a glance

| Command | Purpose | Exit behavior |
| --- | --- | --- |
| `orchestrator scan <target>` | Run security scanners, write reports | Always 0 (reporting only) |
| `orchestrator report --input <dir>` | Re-render a saved `report.json` (merges SBOM if present) | 0, or 2 if no report found |
| `orchestrator policy-check <target>` | Evaluate policy-as-code, gate the build | **Non-zero on violation** |
| `orchestrator sbom <target>` | Generate a CycloneDX SBOM with syft | 0, or 2 if syft is missing |

## Policy-as-code (`policy-check`)

`policy-check` evaluates a set of policies across three engines and returns a
non-zero exit code when a violation meets the failure threshold. It is the CI
gate: wire it as a required step so violating changes cannot merge.

```bash
orchestrator policy-check .                    # gate at MEDIUM and above (default)
orchestrator policy-check . --fail-on high     # only HIGH/CRITICAL failures block
orchestrator policy-check . --strict           # also fail if a policy can't be evaluated
orchestrator policy-check . -o ./reports       # also write reports/policy-report.md
```

### Exit codes

- `0` — no failure at or above the `--fail-on` severity (default: `medium`).
- `1` — at least one blocking failure. With `--strict`, an ERROR (a policy that
  could not be evaluated, e.g. its engine binary is missing) also returns `1`.

### Starter policies

| Policy id | Engine | Severity | What it checks |
| --- | --- | --- | --- |
| `required-license` | OPA/Rego | HIGH | A `LICENSE` (or `COPYING`) file exists at the repo root. |
| `branch-protection-config-present` | OPA/Rego | MEDIUM | Branch protection is declared as code (`.github/settings.yml` with a `branches` block, or a `.github/branch-protection.*` file). |
| `no-root-containers` | Checkov | HIGH | Dockerfiles set a non-root `USER` (Checkov `CKV_DOCKER_3`). Passes vacuously when there are no Dockerfiles. |
| `no-hardcoded-secrets` | gitleaks | HIGH | No secrets are detected in the tree. |

> The `no-hardcoded-secrets` policy reuses the gitleaks scanner from Phase 2.
> If the `gitleaks` binary is not installed, the policy reports **ERROR** (not
> FAIL) and is non-blocking unless `--strict` is used.

### Required engines

- **OPA** — external `opa` binary. Install from https://www.openpolicyagent.org/.
- **Checkov** — Python, installed via `pip install devsecops-orchestrator[policy]`.
- **gitleaks** — external `gitleaks` binary (optional; policy degrades to ERROR).

A missing engine never aborts the whole gate — its policies become ERROR results
and the other engines still run.

## What to do when a scan or gate fails

1. **Read the report.** `scan` writes `report.md` (human-readable) and
   `report.sarif` (uploaded to GitHub code scanning). `policy-check` prints each
   policy verdict and can write `policy-report.md` with `-o`.
2. **Triage by severity.** Address CRITICAL/HIGH first. Use `--fail-on` to set the
   gate threshold appropriate to the repo's risk tolerance.
3. **Fix or justify.** Remediate the finding, or (for policy false positives)
   adjust the policy — see below.
4. **Re-run locally** before pushing: `orchestrator policy-check .`.

## SBOM generation (`sbom`)

`orchestrator sbom <target>` wraps [syft](https://github.com/anchore/syft) to
produce a CycloneDX software bill of materials. It writes:

- `sbom.cyclonedx.json` — the full CycloneDX document (for downstream tooling),
- `sbom.md` — a human-readable component/license summary.

Requires the `syft` binary on PATH; if it is missing the command exits `2`.

`orchestrator report --input <dir>` merges the SBOM summary into the final
Markdown report when `sbom.cyclonedx.json` is present in the input directory,
producing a single document with scan findings + bill of materials.

## Full pipeline

The reusable workflow `.github/workflows/orchestrator-ci.yml` (injected by
repo-forge into scaffolded repos) runs the complete sequence:

```bash
orchestrator scan .          # findings -> report.{md,sarif,json}
orchestrator sbom .          # SBOM -> sbom.cyclonedx.json + sbom.md
orchestrator report -i .     # merged scan + SBOM report
orchestrator policy-check .  # gate: non-zero exit on violation
```

## Cloud drift (`cloud-check`, plugin)

Provided by the optional `orchestrator-cloud-aws` plugin (`pip install
orchestrator-cloud-aws`). It compares live AWS state against the security
baseline that Checkov enforces on IaC and flags drift — e.g. a bucket that is
private in Terraform but public in AWS.

```bash
orchestrator cloud-check --region us-east-1 --fail-on high   # gate on drift
orchestrator cloud-check -o ./reports                        # write cloud-report.md
```

- Exits non-zero when drift at/above `--fail-on` (default `medium`) is found.
- Needs **read-only** AWS credentials at runtime (boto3 chain: OIDC role, instance
  role, SSO, or static keys). The AWS-managed `SecurityAudit` policy is enough.
- Checks: `s3-bucket-public` (↔ Checkov `CKV_AWS_53`), `iam-wildcard-policy`
  (↔ `CKV_AWS_1`). AWS API errors exit `2`.

## How to cut a release

Both packages publish to PyPI via trusted publishing (OIDC) on a version tag —
no tokens. The workflow guards that the tag matches the package version.

**Core (`devsecops-orchestrator`):**

```bash
# 1. bump `version` in pyproject.toml; commit via PR and merge to main
# 2. tag and push:
git tag -a v0.2.1 -m "v0.2.1" && git push origin v0.2.1
# -> .github/workflows/release.yml builds and publishes
```

**Plugin (`orchestrator-cloud-aws`):** uses a distinct tag prefix so it never
collides with the core's `v*` tags.

```bash
# 1. bump `version` in plugins/orchestrator-cloud-aws/pyproject.toml; merge
# 2. tag and push:
git tag -a cloud-aws-v0.1.1 -m "cloud-aws v0.1.1" && git push origin cloud-aws-v0.1.1
# -> .github/workflows/release-plugin.yml builds and publishes
```

Prerequisite (one-time per PyPI project): a Trusted Publisher configured on the
project's PyPI settings — see the header comments in each release workflow for
the exact values. PyPI versions are single-use; a re-release always needs a bump.

## How to add a new scanner

1. Add a module under `src/orchestrator/scanners/` subclassing `Scanner`
   (`base.py`). Implement `build_args(target)` and `parse(payload, target)`; set
   `name`, `binary`, and `ok_exit_codes`.
2. Register it in `ALL_SCANNERS` in `scanners/__init__.py`.
3. Add fixtures under `tests/fixtures/<tool>/` (valid, empty, malformed) and a
   parser test in `tests/unit/test_scanners.py`.
4. Update the `NOTICE` file with the tool's attribution and license.

## How to add or update a policy

- **OPA/Rego policy:** add a `deny` rule to
  `src/orchestrator/policy/rego/repo.rego` and register its id/metadata in
  `OPA_POLICIES` (`opa_runner.py`). Extend the facts document in `facts.py` if the
  rule needs new inputs.
- **Checkov policy:** adjust the check id(s) in `checkov_runner.py`.
- Add tests covering both the passing and failing cases (mock the engine binary;
  see `tests/unit/test_policy_engines.py`), then document the policy in the table
  above.
