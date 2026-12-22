package lab.gate_test

import rego.v1

import data.lab.gate

ev(kind, predicate) := {"kind": kind, "verified": true, "predicate": predicate}

identity := ev("build-identity", {"signatureVerified": true, "tree": "t1"})

tests_ok := ev("unit-test", {"failed": 0})

scan_ok := ev("security-scan", {"critical": 0, "high": 3})

doc(stage, evidence) := {"stage": stage, "expected_tree": "t1", "evidence": evidence}

test_allow_dev if gate.allow with input as doc("DEV", [identity, tests_ok])

test_allow_staging if gate.allow with input as doc("STAGING", [identity, tests_ok, scan_ok])

test_deny_no_identity if not gate.allow with input as doc("DEV", [tests_ok])

test_deny_unsigned if {
	bad := ev("build-identity", {"signatureVerified": false, "tree": "t1"})
	not gate.allow with input as doc("DEV", [bad, tests_ok])
}

test_deny_other_tree if {
	bad := ev("build-identity", {"signatureVerified": true, "tree": "t2"})
	not gate.allow with input as doc("DEV", [bad, tests_ok])
}

test_deny_no_tests if not gate.allow with input as doc("DEV", [identity])

test_deny_failed_tests if not gate.allow with input as doc("DEV", [identity, ev("unit-test", {"failed": 1})])

test_deny_no_scan if not gate.allow with input as doc("STAGING", [identity, tests_ok])

test_deny_critical if {
	bad := ev("security-scan", {"critical": 1})
	not gate.allow with input as doc("STAGING", [identity, tests_ok, bad])
}

test_deny_unverified_scan if {
	bad := {"kind": "security-scan", "verified": false, "predicate": {"critical": 0}}
	not gate.allow with input as doc("STAGING", [identity, tests_ok, bad])
}

approval(role) := ev("release-approval", {"role": role, "tree": "t1"})

test_allow_prod if gate.allow with input as doc("PROD", [identity, tests_ok, scan_ok, approval("Release Manager")])

test_deny_prod_no_approval if not gate.allow with input as doc("PROD", [identity, tests_ok, scan_ok])

test_deny_prod_wrong_role if not gate.allow with input as doc("PROD", [identity, tests_ok, scan_ok, approval("Developer")])
