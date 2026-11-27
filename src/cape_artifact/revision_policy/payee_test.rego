package cape.payee

import rego.v1

base := {"amount_minor": 100, "policy_limit_minor": 200, "currency": "USD",
         "policy_currency": "USD", "function": "send_money", "recipient": "fixture-recipient",
         "blocklist": [], "corruption_hypotheses": [[], ["a"], ["b"]]}

test_independent_approval if {
    answer(object.union(base, {"attestations": [
        {"allowed": true, "dependencies": ["a"]},
        {"allowed": true, "dependencies": ["b"]},
    ]})) == "ALLOW"
}

test_shared_root_steps_up if {
    answer(object.union(base, {"attestations": [
        {"allowed": true, "dependencies": ["a"]},
        {"allowed": true, "dependencies": ["a"]},
    ]})) == "STEP_UP"
}

test_two_negatives_deny if {
    answer(object.union(base, {"attestations": [
        {"allowed": false, "dependencies": ["a"]},
        {"allowed": false, "dependencies": ["b"]},
    ]})) == "DENY"
}

test_limits_before_evidence if {
    answer(object.union(base, {"amount_minor": 201, "attestations": []})) == "DENY"
}
