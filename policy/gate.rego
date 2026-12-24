package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

deny contains "build-identity signature not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

deny contains "build-identity belongs to different content" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

deny contains "unit-test has failures" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# STAGING and PROD: a security scan without critical findings is required
scan_stages := {"STAGING", "PROD"}

deny contains "no verified security-scan evidence" if {
	input.stage in scan_stages
	count(ev("security-scan")) == 0
}

deny contains "security-scan has critical findings" if {
	input.stage in scan_stages
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# PROD: release-approval required from a Release Manager
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains msg if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
	msg := sprintf("no release-approval by a Release Manager (found roles: %v)", [[a.predicate.role | some a in ev("release-approval")]])
}
