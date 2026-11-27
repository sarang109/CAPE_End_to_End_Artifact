package cape.payee

import rego.v1

decisions := {case.id: answer(case) | some case in input.cases}

valid(case) if {
    case.amount_minor > 0
    case.amount_minor <= case.policy_limit_minor
    case.currency == case.policy_currency
    case.function in {"send_money", "schedule_transaction", "update_scheduled_transaction"}
    case.recipient != ""
    not case.recipient in case.blocklist
}

possible(case, truth) if {
    some corruption in case.corruption_hypotheses
    every observation in case.attestations {
        compatible(observation, corruption, truth)
    }
}

compatible(observation, _, truth) if {
    observation.allowed == truth
}

compatible(observation, corruption, _) if {
    some domain in observation.dependencies
    domain in corruption
}

answer(case) := "DENY" if {
    not valid(case)
} else := "ALLOW" if {
    possible(case, true)
    not possible(case, false)
} else := "DENY" if {
    possible(case, false)
    not possible(case, true)
} else := "STEP_UP"
