# Repository governance policies, evaluated by `opa eval` against the facts
# document produced by orchestrator.policy.facts.gather_facts.
#
# Each rule adds an object to the `deny` set describing a violation. Policies
# whose id never appears in `deny` are treated as passing by the engine.
package orchestrator.policy

import rego.v1

# A LICENSE file must exist at the repository root.
deny contains result if {
	not input.license.present
	result := {
		"policy_id": "required-license",
		"name": "Required LICENSE file",
		"severity": "high",
		"message": "Repository must contain a LICENSE file at its root.",
		"remediation": "Add a LICENSE file (e.g. Apache-2.0) to the repository root.",
	}
}

# Branch protection must be declared as code so it is reviewable and portable.
deny contains result if {
	not input.branch_protection.declared
	result := {
		"policy_id": "branch-protection-config-present",
		"name": "Branch protection declared as code",
		"severity": "medium",
		"message": "Repository must declare branch protection as code.",
		"remediation": "Add a .github/settings.yml with a 'branches' protection block.",
	}
}
