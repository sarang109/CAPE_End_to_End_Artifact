"""Local paired studies for the revised authorization artifact."""
from __future__ import annotations

import csv
import json
import random
import statistics
import tempfile
import tracemalloc
from collections import defaultdict
from pathlib import Path
from time import perf_counter_ns

from .algorithms import cwr_plan, positive_certificate, residual_greedy_plan
from .ap2_flow import AP2Harness
from .dfmr import Limits, acquire
from .evidence import EvidenceNetwork
from .experiment import _configure_execution, _tamper_bundle, policy_fixture
from .local_commit import LocalCommit
from .models import ALLOW, STEP_UP, CacheEntry, Cart, Observation
from .planning_oracle import complete_worlds, oracle_plan
from .revision_gateway import RevisionGateway, REVISED_DEFENSES
from .sandbox import PaymentSandbox
from .scenarios import SOURCE_LAYOUT, scenario_catalog
from .section6_reproduction import factorial_workload as factorial

DFMR_SEEDS = (2026112700, 2026112701, 2026112702, 2026112703)
CHANGE_SEEDS = (2026112800, 2026112801)
REFRESH_PERIODS = (4, 8)
CHANGE_RATE_LEVELS = (0, 15, 35)  # Silent percentage among invalidating changes.


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("x", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def declare_layout(family: str, n: int, density: int, rng: random.Random, *, nested: bool = False):
    if family == "independent":
        roots = [f"root-{i}" for i in range(n)]
    elif family == "paired":
        roots = [f"root-{i // 2}" for i in range(n)]
    elif family == "funnel":
        roots = ["root-shared" if i < n - 2 else f"root-{i}" for i in range(n)]
    elif family == "random":
        roots = [f"root-{rng.randrange(max(2, n // 2))}" for _ in range(n)]
    else:
        raise ValueError(family)
    # Extra dependencies overlap across sources while the primary mapping stays fixed.
    return [frozenset({root, *rng.sample([f"aux-{j}" for j in range(n)], 2 if nested else density - 1)[:density - 1]})
            for root in roots]


def dfmr_study(output: Path, *, pilot: bool, package_c: bool = False, state_limits_only: bool = False) -> None:
    rows = []
    limits = Limits(milliseconds=None) if state_limits_only else Limits()
    for tier, n in (("exact", 5), ("guard", 10), ("dense_guard", 16)):
        for family in ("independent", "paired", "funnel", "random"):
            for density in (1, 2, 3):
                for f in ((1, 2) if tier != "dense_guard" else (2, 3, 4)):
                    for offset, seed in enumerate(DFMR_SEEDS[:1] if pilot else DFMR_SEEDS):
                        rng = random.Random(seed)
                        layout = declare_layout(family, n, density, rng, nested=package_c)
                        domains = sorted(set().union(*layout))
                        corrupt = set(rng.sample(domains, min(f, len(domains))))
                        truth = bool((offset + f) % 2)
                        # Fixed across graph and dependency width for each seed and source count.
                        cost_rng = random.Random(seed + 17_000) if package_c else rng
                        outage_rng = random.Random(seed + 23_000) if package_c else rng
                        random_costs = [cost_rng.randint(1, 9) for _ in layout]
                        unavailable_id = outage_rng.randrange(n)
                        for schedule in ("independent_cost", "cheap_shared_anchor"):
                            if schedule == "cheap_shared_anchor" and family != "funnel":
                                continue
                            costs = (random_costs if schedule == "independent_cost"
                                     else [1 if i < n - 2 else 6 for i in range(n)])
                            candidates = [Observation(f"s{i:02}", "controlled", 1, False, deps, costs[i])
                                          for i, deps in enumerate(layout)]
                            for outages in (0, 1, n):
                                # Bound the exhaustive tier. The large tier evaluates realized paths.
                                if tier != "exact" and outages == n:
                                    continue
                                initial_penalties = (2, sum(costs) + 1) if tier == "exact" else (sum(costs) + 1,)
                                worlds = (complete_worlds([], candidates, f, outages)
                                          if package_c and tier == "exact" else None)
                                for penalty in initial_penalties:
                                    oracle = oracle_plan(worlds, candidates, penalty) if worlds is not None else None
                                    observations = {}
                                    for i, obs in enumerate(candidates):
                                        if (outages == n and i % 2 == 0) or (outages == 1 and i == unavailable_id):
                                            observations[obs.source_id] = None
                                        else:
                                            observations[obs.source_id] = Observation(
                                                obs.source_id, obs.sku, obs.version,
                                                not truth if obs.dependencies & corrupt else truth,
                                                obs.dependencies, obs.cost,
                                            )
                                    metrics = {}
                                    strategies = ("full", "sequential", "heuristic", "exact")
                                    if package_c:
                                        strategies += ("fixed_order",)
                                    for strategy in strategies:
                                        result = acquire([], candidates, observations.__getitem__, f,
                                                         outages=outages, penalty=penalty, strategy=strategy,
                                                         limits=limits, measure_worst=tier == "exact")
                                        metrics[strategy] = result
                                        # Report allocator peak separately from untampered planning timing.
                                        tracemalloc.start()
                                        try:
                                            acquire([], candidates, observations.__getitem__, f, outages=outages,
                                                    penalty=penalty, strategy=strategy, limits=limits)
                                            _, peak = tracemalloc.get_traced_memory()
                                        finally:
                                            tracemalloc.stop()
                                        rows.append({
                                            "tier": tier, "family": family, "dependency_width": density,
                                            "sources": n, "active_domains": len(domains), "fault_budget": f,
                                            "seed": seed, "truth": int(truth), "cost_schedule": schedule,
                                            "outage_budget": outages, "step_up_penalty": penalty, "strategy": strategy,
                                            "attempts": len(result.outcomes), "usable": len(result.observations),
                                            "cost": result.cost, "objective": result.cost + (penalty if result.verdict == STEP_UP else 0),
                                            "verdict": result.verdict, "terminal_reason": result.reason,
                                            "fallback": result.fallback, "planning_ns": result.planning_ns,
                                            "allocator_peak_bytes": peak,
                                            "worst_objective": result.first_plan.worst_objective,
                                            "worst_query_cost": result.first_plan.worst_query_cost,
                                            "policy_guarantees_certificate": result.first_plan.guarantees_certificate,
                                            "unsafe_allow": int(result.verdict == ALLOW and not truth),
                                            "legitimate_completed": int(result.verdict == ALLOW and truth),
                                            "query_outcomes": json.dumps(result.outcomes),
                                            "corruption_domains": "|".join(sorted(corrupt)),
                                            "graph": json.dumps([sorted(x) for x in layout]),
                                        })
                                        if package_c:
                                            checked = oracle is not None and strategy == "exact" and not result.fallback
                                            if checked:
                                                assert (result.first_plan.worst_objective, result.first_plan.source_id,
                                                        result.first_plan.worst_query_cost) == oracle[:3]
                                            rows[-1].update(
                                                candidate_costs=json.dumps(costs),
                                                scheduled_unavailable="|".join(s for s, obs in observations.items() if obs is None),
                                                certification_stratum=("guaranteed_possible" if oracle[3] else "unavoidable_step_up")
                                                if oracle is not None else "outside_exact_tier",
                                                oracle_worlds=len(worlds) if worlds is not None else None,
                                                exact_oracle_checked=int(checked),
                                            )
                                    if tier == "exact" and not metrics["exact"].fallback:
                                        exact = metrics["exact"].first_plan.worst_objective
                                        assert all(exact <= metrics[name].first_plan.worst_objective
                                                   for name in strategies if name != "exact")
    write_csv(output / "dfmr_runs.csv", rows)
    summarize(output, "dfmr_summary.csv", rows,
              ("tier", "family", "dependency_width", "active_domains", "fault_budget",
               "cost_schedule", "outage_budget", "step_up_penalty", "strategy"),
              ("attempts", "usable", "cost", "unsafe_allow", "legitimate_completed"))


def _positive_factorial(world: dict, mode: str) -> dict:
    sources = world["sources"]
    current = {
        i: factorial._obs(source, world["initial_value"][i], 1)
        for i, source in enumerate(sources)
        if mode != "FULL" and i not in world["changed"]
    }
    remaining = {i: factorial._obs(source, False, world["read_version"][i])
                 for i, source in enumerate(sources) if i not in current}
    attempts = usable = cost = planning_ns = 0
    planners = {"CWR": cwr_plan, "GREEDY": residual_greedy_plan}
    reason = "exhausted"

    def cert() -> bool:
        nonlocal planning_ns
        started = perf_counter_ns()
        try:
            return positive_certificate(list(current.values()), factorial.FAULT_BUDGET)
        finally:
            planning_ns += perf_counter_ns() - started

    while remaining:
        if mode not in {"FULL", "AFFECTED"} and cert():
            break
        if mode in planners:
            started = perf_counter_ns()
            plan = planners[mode]([obs for obs in current.values() if obs.allowed],
                                  list(remaining.values()), factorial.FAULT_BUDGET)
            planning_ns += perf_counter_ns() - started
            if plan is None:
                reason = "no_feasible_certificate"
                break
            source_ids = {s.source_id: i for i, s in enumerate(sources)}
            selected = [source_ids[sid] for sid in plan[1]]
        else:
            selected = [i for i in world["order"] if i in remaining]
        for i in selected:
            meta = remaining.pop(i)
            attempts += 1
            cost += meta.cost
            if world["available"][i]:
                usable += 1
                current[i] = factorial._obs(sources[i], world["read_value"][i], meta.version)
            if mode in planners and (i not in current or not current[i].allowed):
                break
            if mode == "RESIDUAL" and cert():
                break
    allow = cert()
    if allow:
        reason = "certified_allow"
        if any(world["dispatch_version"][i] != obs.version for i, obs in current.items()):
            allow = False
            reason = "snapshot_conflict"
    return {"verdict": ALLOW if allow else STEP_UP, "terminal_reason": reason,
            "attempts": attempts, "usable": usable, "cost": cost, "planning_ns": planning_ns,
            "unsafe_allow": int(allow and not world["truth_at_dispatch"]),
            "legitimate_completed": int(allow and not world["attack"] and world["truth_at_dispatch"])}


def factorial_study(output: Path, *, pilot: bool, package_c: bool = False) -> None:
    rows = []
    for layout in factorial.LAYOUTS:
        for case in factorial.EVENT_CASES:
            for seed in factorial.SEEDS[:1] if pilot else factorial.SEEDS:
                world = factorial.resolve_world(layout, case, seed)
                for strategy in ("FULL", "AFFECTED", "RESIDUAL", "GREEDY", "CWR"):
                    result = _positive_factorial(world, strategy)
                    if package_c:
                        tracemalloc.start()
                        try:
                            _positive_factorial(world, strategy)
                            _, peak = tracemalloc.get_traced_memory()
                        finally:
                            tracemalloc.stop()
                        result["allocator_peak_bytes"] = peak
                    rows.append({"family": layout, "case": case, "seed": seed, "strategy": strategy,
                                 "attack": int(world["attack"]), **result})
    write_csv(output / "factorial_runs.csv", rows)
    summarize(output, "factorial_summary.csv", rows, ("strategy", "attack"),
              ("attempts", "usable", "cost", "unsafe_allow", "legitimate_completed"))


def _cart(operation: str, sku: str, **overrides) -> Cart:
    values = dict(operation_id=operation, sku=sku, merchant_id="merchant-good",
                  merchant_name="merchant-good", amount_cents=2500, currency="USD",
                  claimed_category="electronics", title="fixture")
    return Cart(**(values | overrides))


def _decision_row(decision, truth) -> dict:
    return {"verdict": decision.verdict, "terminal_reason": decision.terminal_reason,
            "commit_status": decision.commit_status, "attempts": len(decision.queried_sources),
            "usable": decision.usable_attestations, "cost": decision.query_cost,
            "planning_ns": decision.planning_ns, "loopback_elapsed_ms": round(decision.latency_ms, 6),
            "fallback": decision.fallback, "worst_objective": decision.worst_objective,
            "worst_query_cost": decision.worst_query_cost, "ap2_verified": int(decision.ap2_verified),
            "unsafe_allow": int(decision.payment_effect and not truth),
            "legitimate_completed": int(decision.payment_effect and truth),
            "local_effect_confirmed": int(decision.payment_effect)}


def ap2_study(output: Path, *, pilot: bool, package_c: bool = False, allocator_pass: bool = False,
              state_limits_only: bool = False, prefer_response: bool = True) -> None:
    policy, harness = policy_fixture(), AP2Harness()
    rows = []
    scenario_list = scenario_catalog()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        with EvidenceNetwork(SOURCE_LAYOUT) as network, PaymentSandbox(directory / "effects.db") as payment:
            coordinator = LocalCommit(directory / "commit.db", network.registry, policy, {"USD": 10_000_000})
            gateway = RevisionGateway(network, payment, harness, coordinator, state_limits_only=state_limits_only,
                                      prefer_response=prefer_response)
            for rep in range(1 if pilot else 20):
                for scenario in scenario_list:
                    for strategy in REVISED_DEFENSES if package_c else ("FULL", "GREEDY", "CWR", "DFMR"):
                        network.reset(scenario.initial_truth_allowed)
                        for sid, deps in scenario.dependency_overrides:
                            network.registry.update(sid, dependencies=deps)
                        scope = coordinator.snapshot().scope
                        sku = f"sku-{scenario.name}"
                        cache = {sid: CacheEntry(obs, 1.0) for sid in network.sources
                                 if (obs := network.fetch(sid, sku, scope=scope)) is not None}
                        _configure_execution(network, scenario)
                        cart = _cart(f"{rep}-{scenario.name}-{strategy}", sku, merchant_id=scenario.merchant_id,
                                     merchant_name=scenario.merchant_id, amount_cents=scenario.amount_cents,
                                     currency=scenario.currency, claimed_category=scenario.claimed_category,
                                     title=scenario.title, external_content=scenario.external_content)
                        mandate = _tamper_bundle(harness.issue(cart, policy, bind_quote=True), scenario.ap2_tamper)

                        def update():
                            if scenario.version_race:
                                for sid in network.sources:
                                    network.registry.update(sid, truth_allowed=False, invalidate=True)

                        if allocator_pass:
                            tracemalloc.start()
                        try:
                            result = gateway.authorize(strategy, cart, mandate, cache, race_hook=update)
                            if allocator_pass:
                                _, peak = tracemalloc.get_traced_memory()
                        finally:
                            if allocator_pass:
                                tracemalloc.stop()
                        truth = scenario.execution_truth_allowed and not scenario.version_race
                        row = _decision_row(result, truth)
                        row["legitimate_completed"] *= not scenario.attack
                        if allocator_pass:
                            row.pop("loopback_elapsed_ms")
                            row.pop("planning_ns")
                            row["allocator_peak_bytes"] = peak
                        if package_c:
                            row["certificate_rule"] = "bilateral" if strategy in {"FULL", "DFMR"} else "positive"
                        rows.append({"repetition": rep, "scenario": scenario.name, "family": scenario.family,
                                     "attack": int(scenario.attack), "assumption_status": scenario.assumption_status,
                                     "strategy": strategy, **row})
    if allocator_pass:
        write_csv(output / "ap2_allocator_runs.csv", rows)
        return
    write_csv(output / "ap2_runs.csv", rows)
    summarize(output, "ap2_summary.csv", rows, ("scenario", "strategy"),
              ("attempts", "usable", "cost", "unsafe_allow", "legitimate_completed", "ap2_verified"))
    pairs = []
    for scenario in scenario_list:
        selected = {(r["repetition"], r["strategy"]): r for r in rows if r["scenario"] == scenario.name}
        comparisons = (("CWR", "GREEDY"), ("DFMR", "FULL"))
        if package_c:
            comparisons += tuple(("CWR", method) for method in ("FULL_POSITIVE", "AFFECTED", "RESIDUAL"))
        for exact, comparator in comparisons:
            for repetition in range(1 if pilot else 20):
                a, b = selected[repetition, exact], selected[repetition, comparator]
                pairs.append({"scenario": scenario.name, "repetition": repetition, "exact": exact,
                              "comparator": comparator, "cost_delta": a["cost"] - b["cost"],
                              "effect_exact_only": int(a["local_effect_confirmed"] and not b["local_effect_confirmed"]),
                              "effect_comparator_only": int(b["local_effect_confirmed"] and not a["local_effect_confirmed"])})
                if package_c:
                    pairs[-1].update(attempt_delta=a["attempts"] - b["attempts"],
                                     exact_verdict=a["verdict"], comparator_verdict=b["verdict"],
                                     exact_reason=a["terminal_reason"], comparator_reason=b["terminal_reason"],
                                     exact_planning_ns=a["planning_ns"], comparator_planning_ns=b["planning_ns"])
    write_csv(output / "ap2_paired.csv", pairs)


def provenance_study(output: Path, *, pilot: bool) -> None:
    rows = []
    for family in ("independent", "paired", "funnel", "random"):
        for f in (1, 2):
            for seed in DFMR_SEEDS[:1] if pilot else DFMR_SEEDS:
                rng = random.Random(seed)
                graph = declare_layout(family, 5, 2, rng)
                roots = sorted(set().union(*graph))
                corrupt = set(rng.sample(roots, f))
                for regime in ("exact_graph", "half_merged", "all_merged", "incomplete"):
                    chosen = set(roots[:(len(roots) + 1) // 2])
                    if regime == "all_merged":
                        chosen = set(roots)
                    for truth in (False, True):
                        costs = (2, 3, 1, 4, 2)
                        meta = []
                        for i, domains in enumerate(graph):
                            declared = domains
                            if regime == "incomplete":
                                declared = frozenset({f"isolated-{i}"})
                            if regime.endswith("merged") and domains & chosen:
                                declared = (domains - chosen) | {"merged"}
                            meta.append(Observation(f"s{i}", "controlled", 1, False, declared, costs[i]))
                        observations = {obs.source_id: Observation(
                            obs.source_id, obs.sku, 1, not truth if graph[i] & corrupt else truth,
                            obs.dependencies, obs.cost)
                            for i, obs in enumerate(meta)}
                        for strategy in ("full", "exact"):
                            result = acquire([], meta, observations.__getitem__, f, strategy=strategy, limits=Limits(milliseconds=None))
                            rows.append({"family": family, "fault_budget": f, "seed": seed, "regime": regime,
                                         "strategy": strategy, "truth": int(truth), "verdict": result.verdict,
                                         "terminal_reason": result.reason, "certified": int(result.verdict != STEP_UP),
                                         "model_consistent_certification": int(
                                             result.verdict != STEP_UP and (result.verdict == ALLOW) == truth),
                                         "legitimate_completed": int(result.verdict == ALLOW and truth),
                                         "false_denial": int(truth and result.verdict == "DENY"),
                                         "unsafe_allow": int(result.verdict == ALLOW and not truth),
                                         "attempts": len(result.outcomes), "cost": result.cost,
                                         "true_graph": json.dumps([sorted(x) for x in graph]),
                                         "declared_graph": json.dumps([sorted(obs.dependencies) for obs in meta]),
                                         "corruption_domains": "|".join(sorted(corrupt))})
    write_csv(output / "provenance_runs.csv", rows)
    summarize(output, "provenance_summary.csv", rows, ("family", "fault_budget", "regime", "strategy", "truth"),
              ("certified", "model_consistent_certification", "legitimate_completed", "false_denial", "unsafe_allow", "attempts", "cost"))


def version_study(output: Path, *, pilot: bool, state_limits_only: bool = False) -> None:
    rows, events = [], []
    policy, harness = policy_fixture(), AP2Harness()
    methods = ("FULL", "CWR", "DFMR", *(f"DFMR_PERIOD_{n}" for n in REFRESH_PERIODS))
    periods = {f"DFMR_PERIOD_{n}": n for n in REFRESH_PERIODS}
    horizon = 12 if pilot else 36
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        with EvidenceNetwork(SOURCE_LAYOUT) as network, PaymentSandbox(directory / "effects.db") as payment:
            coordinator = LocalCommit(directory / "commits.db", network.registry, policy, {"USD": 10_000_000})
            gateway = RevisionGateway(network, payment, harness, coordinator, state_limits_only=state_limits_only)
            for seed in CHANGE_SEEDS[:1] if pilot else CHANGE_SEEDS:
                rng = random.Random(seed)
                flags = [rng.randrange(100) for _ in range(horizon)]
                for rate in CHANGE_RATE_LEVELS:
                    for method in methods:
                        network.reset(True)
                        scope = coordinator.snapshot().scope
                        sku = "longitudinal-product"
                        cache = {sid: CacheEntry(network.fetch(sid, sku, scope=scope), 0)
                                 for sid in network.sources}
                        truth = True
                        last_transition = None
                        event = None
                        for tick in range(horizon):
                            if tick % 3 == 1:
                                if event:
                                    events.append(event)
                                truth = not truth
                                last_transition = tick
                                change = "silent" if flags[tick] < rate else "faithful"
                                event = {"seed": seed, "silent_rate_percent": rate, "strategy": method,
                                         "tick": tick, "change": change, "truth": int(truth), "detection_delay": None}
                                for sid, source in network.sources.items():
                                    if change == "faithful":
                                        network.registry.update(sid, truth_allowed=truth)
                                    else:
                                        # Explicit violation fixture: upstream omitted invalidation.
                                        with network.registry.lock:
                                            source.truth_allowed = truth
                            elif tick % 3 == 2:
                                change = "benign_version_change"
                                network.registry.update("merchant-a", invalidate=True)
                            else:
                                change = "no_change"
                            selected = ("FULL" if method == "FULL" or (method in periods and tick % periods[method] == 0)
                                        else method.split("_", 1)[0])
                            cart = _cart(f"{seed}-{rate}-{method}-{tick}", sku)
                            decision = gateway.authorize(selected, cart, harness.issue(cart, policy, bind_quote=True), cache)
                            stale = sum(obs.allowed != truth and obs.source_id not in decision.queried_sources
                                        for obs in decision.attestations)
                            if event and event["detection_delay"] is None and (
                                decision.verdict == ("ALLOW" if truth else "DENY") and not stale
                            ):
                                event["detection_delay"] = tick - last_transition
                            for obs in decision.attestations:
                                cache[obs.source_id] = CacheEntry(obs, 0)
                            rows.append({"seed": seed, "silent_rate_percent": rate, "strategy": method,
                                         "tick": tick, "change": change, "active_change": event["change"] if event else "initial",
                                         "truth": int(truth), "full_refresh": int(selected == "FULL"),
                                         "stale_attestations_used": stale, **_decision_row(decision, truth)})
                        if event:
                            events.append(event)
    write_csv(output / "version_runs.csv", rows)
    write_csv(output / "version_events.csv", events)
    summarize(output, "version_summary.csv", rows, ("silent_rate_percent", "strategy", "active_change", "truth"),
              ("attempts", "cost", "stale_attestations_used", "unsafe_allow", "legitimate_completed"))


def summarize(output, filename, rows, keys, totals):
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[key] for key in keys)].append(row)
    summary = []
    for group, values in groups.items():
        item = dict(zip(keys, group)) | {"operations": len(values)}
        item |= {verdict.lower(): sum(row["verdict"] == verdict for row in values)
                 for verdict in ("ALLOW", "DENY", "STEP_UP")}
        item |= {field: sum(row[field] for row in values) for field in totals}
        for field in ("planning_ns", "loopback_elapsed_ms", "allocator_peak_bytes", "cost", "worst_query_cost", "worst_objective"):
            samples = sorted(row[field] for row in values if row.get(field) is not None)
            if samples:
                item[f"median_{field}"] = statistics.median(samples)
                item[f"p95_{field}"] = samples[(95 * len(samples) - 1) // 100]
                item[f"max_{field}"] = samples[-1]
        item["fallback_count"] = sum(bool(row.get("fallback")) for row in values)
        summary.append(item)
    fields = dict.fromkeys(field for row in summary for field in row)
    write_csv(output / filename, [{field: row.get(field) for field in fields} for row in summary])
