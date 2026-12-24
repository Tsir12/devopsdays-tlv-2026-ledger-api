package lab.gate

import rego.v1

# helpers
good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test",
	"predicate": {"failed": 0, "total": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test",
	"predicate": {"critical": 0, "high": 2},
}

base_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

base_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

# --- allow ---

test_allow_dev if {
	allow with input as base_dev
}

test_allow_staging if {
	allow with input as base_staging
}

# --- deny: no build-identity ---

test_deny_no_build_identity if {
	d := deny with input as object.union(base_dev, {"evidence": [good_unit_test]})
	"no verified build-identity evidence" in d
}

# --- deny: signature not verified ---

test_deny_signature_not_verified if {
	bad := object.union(good_build_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}})
	d := deny with input as object.union(base_dev, {"evidence": [bad, good_unit_test]})
	"build-identity signature not verified" in d
}

# --- deny: wrong tree ---

test_deny_wrong_tree if {
	bad := object.union(good_build_identity, {"predicate": {"signatureVerified": true, "tree": "different"}})
	d := deny with input as object.union(base_dev, {"evidence": [bad, good_unit_test]})
	"build-identity belongs to different content" in d
}

# --- deny: no unit-test ---

test_deny_no_unit_test if {
	d := deny with input as object.union(base_dev, {"evidence": [good_build_identity]})
	"no verified unit-test evidence" in d
}

# --- deny: unit-test failures ---

test_deny_unit_test_failures if {
	bad := object.union(good_unit_test, {"predicate": {"failed": 1, "total": 10}})
	d := deny with input as object.union(base_dev, {"evidence": [good_build_identity, bad]})
	"unit-test has failures" in d
}

# --- deny: no security-scan on STAGING ---

test_deny_no_security_scan_staging if {
	d := deny with input as object.union(base_staging, {"evidence": [good_build_identity, good_unit_test]})
	"no verified security-scan evidence" in d
}

# --- deny: critical findings on STAGING ---

test_deny_critical_findings_staging if {
	bad := object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}})
	d := deny with input as object.union(base_staging, {"evidence": [good_build_identity, good_unit_test, bad]})
	"security-scan has critical findings" in d
}

# --- security-scan rules do NOT fire on DEV ---

test_no_scan_required_on_dev if {
	allow with input as base_dev
}

# helpers for PROD
good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "test",
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
}

base_prod := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval],
}

# --- allow PROD ---

test_allow_prod if {
	allow with input as base_prod
}

# --- deny: no security-scan on PROD, even with a valid approval ---

test_deny_no_security_scan_prod if {
	d := deny with input as object.union(base_prod, {"evidence": [good_build_identity, good_unit_test, good_release_approval]})
	d == {"no verified security-scan evidence"}
}

# --- deny: security-scan present on PROD but its signature is not verified ---

test_deny_unverified_security_scan_prod if {
	bad := object.union(good_security_scan, {"verified": false})
	d := deny with input as object.union(base_prod, {"evidence": [good_build_identity, good_unit_test, bad, good_release_approval]})
	d == {"no verified security-scan evidence"}
}

# --- deny: critical findings on PROD, even with a valid approval ---

test_deny_critical_findings_prod if {
	bad := object.union(good_security_scan, {"predicate": {"critical": 3, "high": 0}})
	d := deny with input as object.union(base_prod, {"evidence": [good_build_identity, good_unit_test, bad, good_release_approval]})
	d == {"security-scan has critical findings"}
}

# --- deny: no release-approval on PROD ---

test_deny_no_release_approval_prod if {
	d := deny with input as object.union(base_prod, {"evidence": [good_build_identity, good_unit_test, good_security_scan]})
	"no verified release-approval evidence" in d
}

# --- deny: release-approval from wrong role ---

test_deny_wrong_role_prod if {
	bad := object.union(good_release_approval, {"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0012345"}})
	d := deny with input as object.union(base_prod, {"evidence": [good_build_identity, good_unit_test, good_security_scan, bad]})
	count([msg | some msg in d; startswith(msg, "no release-approval by a Release Manager")]) > 0
}

# --- wrong-role approval does NOT block a later correct one ---

test_wrong_role_does_not_block_correct_role if {
	wrong := object.union(good_release_approval, {"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0099"}})
	allow with input as object.union(base_prod, {"evidence": [good_build_identity, good_unit_test, good_security_scan, wrong, good_release_approval]})
}

# --- release-approval rules do NOT fire outside PROD ---

test_no_approval_required_on_staging if {
	allow with input as base_staging
}
