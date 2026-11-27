"""Independent complete-world oracle for the small planning workloads."""
from __future__ import annotations

from collections import defaultdict
from functools import cache
from itertools import combinations, product

from .models import Observation


def complete_worlds(current: list[Observation], candidates: list[Observation],
                    fault_budget: int, outages: int) -> frozenset:
    domains = sorted({d for source in (*current, *candidates) for d in source.dependencies})
    worlds = set()
    for size in range(min(len(domains), fault_budget) + 1):
        for subset in combinations(domains, size):
            corrupted = set(subset)
            for truth in (False, True):
                if any(obs.allowed != truth and not obs.dependencies & corrupted for obs in current):
                    continue
                outcomes = [(False, True, None) if obs.dependencies & corrupted else (truth, None)
                            for obs in candidates]
                for values in product(*outcomes):
                    if values.count(None) <= outages:
                        worlds.add((truth, values))
    return frozenset(worlds)


def oracle_plan(worlds: frozenset, candidates: list[Observation], penalty: int, *, prefer_response=True):
    """Return exact objective, tie-broken first source, acquisition max and capability."""
    def by_outcomes(active, remaining):
        labels = defaultdict(set)
        for truth, outcomes in active:
            labels[tuple(outcomes[i] for i in remaining)].add(truth)
        return labels.values()

    @cache
    def solve(active, remaining):
        truths = {truth for truth, _ in active}
        if not truths:
            return None, None, None
        if len(truths) == 1:
            return 0, None, 0
        if not remaining or all(len(labels) == 2 for labels in by_outcomes(active, remaining)):
            return penalty, None, 0
        best = best_rank = None
        for i in remaining:
            partitions = defaultdict(set)
            for world in active:
                partitions[world[1][i]].add(world)
            rest = tuple(j for j in remaining if j != i)
            branches = {reply: solve(frozenset(group), rest) for reply, group in partitions.items()}
            action = candidates[i]
            value = (action.cost + max(tail[0] for tail in branches.values()), action.source_id,
                     action.cost + max(tail[2] for tail in branches.values()))
            if best_rank is not None and value[0] > best_rank[0]:
                continue
            response_cost = 0
            if prefer_response:
                # Filter complete worlds to factual replies on all future reads.
                # This is independent of the production outage-counter encoding.
                response_values = []
                for reply, group in partitions.items():
                    if reply is None:
                        continue
                    answering_worlds = frozenset(
                        world for world in group if all(world[1][j] is not None for j in rest)
                    )
                    if answering_worlds:
                        response_values.append(solve(answering_worlds, rest)[0])
                response_cost = action.cost + max(response_values, default=float("inf"))
            rank = (value[0], response_cost, action.source_id)
            if best_rank is None or rank < best_rank:
                best_rank, best = rank, value
        return best

    remaining = tuple(range(len(candidates)))
    try:
        return (*solve(worlds, remaining), bool(worlds) and
                all(len(labels) == 1 for labels in by_outcomes(worlds, remaining)))
    finally:
        solve.cache_clear()
