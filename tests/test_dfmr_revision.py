import itertools

from cape_artifact.dfmr import Limits, WorldModel, acquire
from cape_artifact.models import ALLOW, DENY, STEP_UP, Observation
from cape_artifact.planning_oracle import complete_worlds, oracle_plan


def evidence(sid, deps, cost=1, sign=False):
    return Observation(sid, "sku", 1, sign, frozenset(deps), cost)


def test_exact_matches_independently_enumerated_worlds():
    graphs = (
        ("a", "b", "c"),
        ("a", "a", "b"),
        ("ab", "ac", "bc"),
        ("a", "a", "a"),
        ("ab", "b", "c"),
    )
    for deps, costs, f, outages, penalty, retained_signs in itertools.product(
        graphs, ((1, 1, 1), (4, 2, 1)), (0, 1, 2), (0, 1, 3), (2, 10), ((), (True,), (False, True))
    ):
        retained = [evidence(f"retained{i}", root, sign=sign)
                    for i, (root, sign) in enumerate(zip(("a", "b"), retained_signs))]
        candidates = [evidence(f"s{i}", root, cost)
                      for i, (root, cost) in enumerate(zip(deps, costs))]
        model = WorldModel(retained, candidates, f, outages, penalty)
        plan = model.exact(model.initial)
        assert (plan.worst_objective, plan.source_id, plan.worst_query_cost) == oracle_plan(
            complete_worlds(retained, candidates, f, outages), candidates, penalty
        )[:3]


def test_uncertifiable_availability_profiles_and_resource_exits():
    candidates = [evidence("a", "a"), evidence("b", "b")]
    result = acquire([], candidates, lambda _: None, 0, outages=2, penalty=9)
    assert (result.verdict, result.reason, result.first_plan.source_id) == (STEP_UP, "exhausted", "a")
    assert result.first_plan.worst_objective == 11
    assert result.first_plan.worst_query_cost == 2
    assert result.observations == []
    assert result.outcomes == {"a": None, "b": None}
    unbounded = acquire([], candidates, lambda _: None, 0, outages=0)
    assert unbounded.reason == "outage_budget_exceeded"
    for cap, expected in ((Limits(candidates=1), "candidate_cap"), (Limits(states=1), "state_cap"),
                          (Limits(milliseconds=0), "time_cap")):
        guarded = acquire([], candidates, lambda sid: evidence(sid, sid, sign=True), 0, limits=cap)
        assert (guarded.verdict, guarded.fallback) == (ALLOW, expected)
    oversized = acquire([], candidates, lambda _: None, 1, limits=Limits(hypotheses=1))
    assert oversized.reason == "hypothesis_cap" and not oversized.outcomes


def test_inconsistent_state_and_invalid_response_are_distinct():
    conflict = [evidence("a", "a"), evidence("b", "b", sign=True)]
    empty = acquire(conflict, [], lambda _: None, 0)
    assert (empty.verdict, empty.reason) == (STEP_UP, "inconsistent")
    candidate = evidence("c", "a")
    invalid = Observation("c", "sku", 1, False, frozenset("a"), 1, signature_valid=False)
    result = acquire([], [candidate], lambda _: invalid, 0, outages=1)
    assert result.observations == []
    assert result.outcomes["c"] is None
    factual = acquire([], [candidate], lambda _: candidate, 0, outages=1)
    assert factual.verdict == DENY


def test_capped_margin_lacks_worst_case_diminishing_returns():
    initial = [evidence("p1", "ab", sign=True), evidence("n1", "cd")]
    extended = [*initial, evidence("p2", "b", sign=True), evidence("n2", "d")]
    pending = [evidence("next", "ac")]
    gains = []
    for current in (initial, extended):
        model = WorldModel(current, pending, 1)
        branches = list(model.branches(model.initial, 0))
        oracle_worlds = complete_worlds(current, pending, 1, 0)
        assert {sign for sign, _ in branches} == {responses[0] for _, responses in oracle_worlds} == {False, True}
        gains.append(min(model.margin(state) - model.margin(model.initial) for _, state in branches))
    assert gains == [0, 1]


def test_responding_branch_tie_break_preserves_minimax_objective():
    candidates = [evidence("a", "a", 3), evidence("b", "b", 1)]
    outcomes = complete_worlds([], candidates, 0, 2)
    for prefer_response, expected_source in ((False, "a"), (True, "b")):
        model = WorldModel([], candidates, 0, 2, 10, prefer_response=prefer_response)
        plan = model.exact(model.initial)
        assert (plan.worst_objective, plan.source_id, plan.worst_query_cost) == (
            14, expected_source, 4
        ) == oracle_plan(outcomes, candidates, 10, prefer_response=prefer_response)[:3]
