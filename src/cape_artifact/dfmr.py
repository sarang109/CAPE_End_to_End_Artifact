"""Finite-world DFMR with explicit non-response and bounded planning."""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from functools import cache
from itertools import accumulate, combinations
from math import comb
from time import perf_counter_ns
from typing import Callable, Sequence

from .models import ALLOW, DENY, STEP_UP, Observation

Outcome = bool | None
State = tuple[int, int, int, int]


@dataclass(frozen=True)
class Limits:
    candidates: int = 8
    hypotheses: int = 4096
    states: int = 30_000
    milliseconds: float | None = 100.0


class PlanningLimit(Exception):
    pass


@dataclass(frozen=True)
class Plan:
    source_id: str | None
    reason: str
    worst_objective: int | None = None
    worst_query_cost: int | None = None
    guarantees_certificate: bool | None = None


@dataclass
class Acquisition:
    observations: list[Observation]
    outcomes: dict[str, Outcome]
    verdict: str
    reason: str
    first_plan: Plan
    fallback: str
    planning_ns: int
    cost: int


class WorldModel:
    """Each bit is a fixed corruption set. A mask per truth retains survivors.

    Previously queried sources are removed permanently. Their exact responses
    matter only through the two masks and the remaining unavailability budget.
    """

    def __init__(self, current: Sequence[Observation], candidates: Sequence[Observation],
                 fault_budget: int, outages: int = 0, penalty: int | None = None,
                 limits: Limits = Limits(), *, prefer_response: bool = True):
        if fault_budget < 0 or outages < 0 or (penalty is not None and penalty < 0):
            raise ValueError("fault, outage and penalty parameters must be nonnegative")
        self.sources = tuple(sorted(candidates, key=lambda obs: obs.source_id))
        self.penalty = sum(obs.cost for obs in candidates) + 1 if penalty is None else penalty
        self.fault_budget = fault_budget
        self.limits = limits
        self.prefer_response = prefer_response
        observations = (*current, *self.sources)
        if len({obs.source_id for obs in observations}) != len(observations):
            raise ValueError("source IDs must be unique across retained and candidate evidence")
        if any(source.cost <= 0 for source in self.sources):
            raise ValueError("candidate costs must be positive")
        domains = sorted({domain for obs in observations for domain in obs.dependencies})
        sizes = range(min(fault_budget, len(domains)) + 1)
        self.layer_ends = tuple(accumulate(comb(len(domains), size) for size in sizes))
        count = self.layer_ends[-1]
        if count > limits.hypotheses:
            raise PlanningLimit("hypothesis_cap")
        hypotheses = tuple(frozenset(item) for size in sizes for item in combinations(domains, size))
        dependent = {
            deps: sum(1 << i for i, world in enumerate(hypotheses) if deps & world)
            for deps in {obs.dependencies for obs in observations}
        }
        self.corruptible = tuple(dependent[obs.dependencies] for obs in self.sources)
        allow = deny = (1 << count) - 1
        for obs in current:
            if not obs.signature_valid:
                raise ValueError("retained evidence must be verified")
            if obs.allowed:
                deny &= dependent[obs.dependencies]
            else:
                allow &= dependent[obs.dependencies]
        self.initial = (allow, deny, (1 << len(self.sources)) - 1, outages)
        self._solved: dict[State, tuple[int, int, bool, int]] = {}

    @staticmethod
    def indices(mask: int):
        while mask:
            bit = mask & -mask
            yield bit.bit_length() - 1
            mask ^= bit

    def advance(self, state: State, i: int, outcome: Outcome) -> State:
        allow, deny, remaining, outages = state
        if not remaining & (1 << i):
            raise ValueError("each source can be attempted once")
        remaining ^= 1 << i
        if outcome is None:
            return (allow, deny, remaining, outages - 1) if outages else (0, 0, remaining, 0)
        if outcome:
            deny &= self.corruptible[i]
        else:
            allow &= self.corruptible[i]
        return allow, deny, remaining, outages

    def branches(self, state: State, i: int):
        for outcome in (False, True, None):
            next_state = self.advance(state, i, outcome)
            if next_state[0] or next_state[1]:
                yield outcome, next_state

    def terminal(self, state: State) -> str | None:
        allow, deny, remaining, _ = state
        if not allow and not deny:
            return "inconsistent"
        if not deny:
            return "certified_allow"
        if not allow:
            return "certified_deny"
        if not remaining:
            return "exhausted"
        # A feasible truth has an all-truthful continuation. If even that
        # continuation leaves an opposite world, no mixed path can eliminate it.
        for i in self.indices(remaining):
            allow &= self.corruptible[i]
            deny &= self.corruptible[i]
            if not allow or not deny:
                return None
        return "no_feasible_certificate"

    def exact(self, state: State) -> Plan:
        if self.terminal(state) is None and state[2].bit_count() > self.limits.candidates:
            raise PlanningLimit("candidate_cap")
        deadline = (None if self.limits.milliseconds is None else
                    perf_counter_ns() + int(1_000_000 * self.limits.milliseconds))
        visited = 0
        solved = {}

        @cache
        def solve(node: State) -> tuple[int, int, bool, int]:
            nonlocal visited
            visited += 1
            if visited > self.limits.states:
                raise PlanningLimit("state_cap")
            if deadline is not None and perf_counter_ns() >= deadline:
                raise PlanningLimit("time_cap")
            terminal = self.terminal(node)
            if terminal:
                certified = terminal.startswith("certified")
                return (0 if certified else self.penalty, 0, certified, -1)
            best = best_rank = None
            for i in self.indices(node[2]):
                branches = [(outcome, branch, solve(branch)) for outcome, branch in self.branches(node, i)]
                cost = self.sources[i].cost
                worst = cost + max(tail[0] for _, _, tail in branches)
                if best_rank is not None and worst > best_rank[0]:
                    continue
                response_worst = worst
                if self.prefer_response and node[3]:
                    # The secondary objective excludes unavailability throughout
                    # the recurrence. Actual execution keeps its outage budget.
                    response_worst = cost + max(solve((*branch[:3], 0))[0]
                                                for outcome, branch, _ in branches if outcome is not None)
                rank = (worst, response_worst if self.prefer_response else 0, i)
                if best_rank is None or rank < best_rank:
                    best_rank = rank
                    best = (worst, cost + max(tail[1] for _, _, tail in branches),
                            all(tail[2] for _, _, tail in branches), i)
            solved[node] = best
            return best

        terminal = self.terminal(state)
        if terminal == "inconsistent":
            return Plan(None, terminal)
        if terminal:
            certified = terminal.startswith("certified")
            return Plan(None, terminal, 0 if certified else self.penalty, 0, certified)
        try:
            objective, cost, guarantee, i = self._solved.get(state) or solve(state)
            self._solved.update(solved)
        finally:
            solve.cache_clear()
        return Plan(self.sources[i].source_id, "exact", objective, cost, guarantee)

    def margin(self, state: State) -> int:
        if not state[0] or not state[1]:
            return self.fault_budget + 1
        # Hypotheses are sorted by size. Count the selected bit's layer.
        lowest = max((mask & -mask).bit_length() - 1 for mask in state[:2])
        return next(size for size, bound in enumerate(self.layer_ends) if lowest < bound)

    def heuristic(self, state: State) -> int:
        base = self.margin(state)

        def rank(i: int):
            gains = [self.margin(branch) - base for _, branch in self.branches(state, i)]
            cost = self.sources[i].cost
            return (-Fraction(min(gains), cost), -Fraction(max(gains), cost), cost, i)

        return min(self.indices(state[2]), key=rank)

    def evaluate(self, state: State, strategy: str) -> tuple[int, int, bool]:
        """Enumerate a fixed comparator policy on the same feasible branches."""
        @cache
        def visit(node: State) -> tuple[int, int, bool]:
            terminal = self.terminal(node)
            if terminal and (strategy != "full" or not node[2] or terminal == "inconsistent"):
                certified = terminal.startswith("certified")
                return (0 if certified else self.penalty, 0, certified)
            i = self.choose(node, strategy)
            tails = [visit(branch) for _, branch in self.branches(node, i)]
            cost = self.sources[i].cost
            return cost + max(t[0] for t in tails), cost + max(t[1] for t in tails), all(t[2] for t in tails)
        try:
            return visit(state)
        finally:
            visit.cache_clear()

    def choose(self, state: State, strategy: str) -> int:
        available = self.indices(state[2])
        if strategy in {"full", "fixed_order"}:
            return next(available)
        if strategy == "sequential":
            return min(available, key=lambda i: (self.sources[i].cost, i))
        if strategy == "heuristic":
            return self.heuristic(state)
        raise ValueError(f"unknown comparator: {strategy}")


def acquire(current: Sequence[Observation], candidates: Sequence[Observation],
            fetch: Callable[[str], Observation | None], fault_budget: int, *,
            outages: int = 0, penalty: int | None = None, strategy: str = "exact",
            limits: Limits = Limits(), measure_worst: bool = False,
            prefer_response: bool = True) -> Acquisition:
    observed = list(current)
    outcomes: dict[str, Outcome] = {}
    cost = 0
    planning_ns = 0
    first_plan = None
    fallback = ""
    try:
        started = perf_counter_ns()
        model = WorldModel(current, candidates, fault_budget, outages, penalty, limits, prefer_response=prefer_response)
        planning_ns += perf_counter_ns() - started
    except PlanningLimit as exc:
        reason = str(exc)
        return Acquisition(observed, outcomes, STEP_UP, reason, Plan(None, reason), "",
                           perf_counter_ns() - started, cost)

    state = model.initial
    by_id = {source.source_id: i for i, source in enumerate(model.sources)}
    while True:
        started = perf_counter_ns()
        terminal = model.terminal(state)
        if terminal and (strategy != "full" or not state[2]):
            verdict = {"certified_allow": ALLOW, "certified_deny": DENY}.get(terminal, STEP_UP)
            if first_plan is None:
                first_plan = model.exact(state)
            planning_ns += perf_counter_ns() - started
            return Acquisition(observed, outcomes, verdict, terminal, first_plan, fallback, planning_ns, cost)
        plan = None
        if strategy == "exact":
            try:
                plan = model.exact(state)
                i = by_id[plan.source_id]
            except PlanningLimit as exc:
                fallback = str(exc)
                strategy = "heuristic"
        if plan is None:
            i = model.choose(state, strategy)
            metrics = (None,) * 3
            if measure_worst and first_plan is None:
                before_analysis = perf_counter_ns()
                metrics = model.evaluate(state, strategy)
                started += perf_counter_ns() - before_analysis
            plan = Plan(model.sources[i].source_id, strategy, *metrics)
        if first_plan is None:
            first_plan = plan
        planning_ns += perf_counter_ns() - started
        source = model.sources[i]
        cost += source.cost
        obs = fetch(source.source_id)
        if obs is not None and obs.signature_valid:
            if (obs.source_id, obs.sku, obs.version, obs.dependencies, obs.cost) != (
                source.source_id, source.sku, source.version, source.dependencies, source.cost
            ):
                outcomes[source.source_id] = None
                return Acquisition(observed, outcomes, STEP_UP, "snapshot_conflict",
                                   first_plan, fallback, planning_ns, cost)
            observed.append(obs)
            outcome = obs.allowed
        else:
            outcome = None
        outcomes[source.source_id] = outcome
        exceeded_outages = outcome is None and not state[3]
        state = model.advance(state, i, outcome)
        if exceeded_outages:
            return Acquisition(observed, outcomes, STEP_UP, "outage_budget_exceeded",
                               first_plan, fallback, planning_ns, cost)
