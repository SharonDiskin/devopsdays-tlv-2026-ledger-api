package lab.gate

import rego.v1

# Fail closed: allowed only when nothing denies.
default allow := false

allow if count(deny) == 0

verified(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

deny contains "unknown target stage" if not input.stage in {"DEV", "STAGING"}

deny contains "no verified build-identity evidence" if count(verified("build-identity")) == 0

deny contains "commit signature was not verified" if {
	some e in verified("build-identity")
	object.get(e.predicate, "signatureVerified", false) != true
}

deny contains "build identity belongs to different content" if {
	some e in verified("build-identity")
	object.get(e.predicate, "tree", "") != object.get(input, "expected_tree", "missing")
}

deny contains "no verified unit-test evidence" if count(verified("unit-test")) == 0

deny contains "unit tests failed or result is missing" if {
	some e in verified("unit-test")
	object.get(e.predicate, "failed", -1) != 0
}

deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(verified("security-scan")) == 0
}

deny contains "security scan has critical findings or no result" if {
	input.stage == "STAGING"
	some e in verified("security-scan")
	object.get(e.predicate, "critical", -1) != 0
}
