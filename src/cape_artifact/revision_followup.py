"""Controlled follow-up studies for the final revision."""
from __future__ import annotations

import hashlib
import json
import random
import statistics
from collections import defaultdict
from dataclasses import replace
from functools import cache
from pathlib import Path

from .algorithms import cwr_plan, positive_certificate
from .dfmr import Limits, acquire
from .models import ALLOW, DENY, STEP_UP, Observation
from .revision_archive import read_csv
from .revision_studies import declare_layout, write_csv
from .scenarios import SOURCE_LAYOUT
from .section6_reproduction import dfmr_benchmark

STUDY_LIMITS = Limits(candidates=14, states=400_000, milliseconds=None)
RUNTIME_STATE_LIMITS = Limits(milliseconds=None)
REFRESH_SEEDS = range(2026120000, 2026120300)
MERGE_SEEDS = range(2026130000, 2026130080)
RATES = (15, 35)
REFRESH_POLICIES = ("none", "every_8", "every_4", "random_25", "every_2", "random_50", "full")


def _summarize(output, name, rows, group_names, totals, metrics):
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[key] for key in group_names)].append(row)
    result = []
    for key, group in groups.items():
        summary = dict(zip(group_names, key))
        summary["cases"] = len(group)
        summary.update({field: sum(row[field] for row in group) for field in totals})
        for field in metrics:
            data = sorted(row[field] for row in group if row[field] is not None)
            summary[f"mean_{field}"] = statistics.fmean(data) if data else None
            summary[f"median_{field}"] = statistics.median(data) if data else None
            summary[f"max_{field}"] = data[-1] if data else None
        result.append(summary)
    write_csv(output / name, result)


def _graph_sample(row, fresh: bool):
    costs = json.loads(row["candidate_costs"])
    layouts = [frozenset(deps) for deps in json.loads(row["graph"])]
    seed = int(row["seed"]) + (4096 if fresh else 0)
    n, f, outages = (int(row[key]) for key in ("sources", "fault_budget", "outage_budget"))
    corruption = set(row["corruption_domains"].split("|"))
    unavailable = set(row["scheduled_unavailable"].split("|"))
    if fresh:
        rng = random.Random(seed)
        layouts = declare_layout(row["family"], n, int(row["dependency_width"]), rng, nested=True)
        domains = sorted(set().union(*layouts))
        corruption = set(rng.sample(domains, min(f, len(domains))))
        if row["cost_schedule"] == "independent_cost":
            cost_rng = random.Random(seed + 17_000)
            costs = [cost_rng.randint(1, 9) for _ in layouts]
        if outages == 1:
            unavailable = {f"s{random.Random(seed + 23_000).randrange(n):02}"}
    metadata = [Observation(f"s{i:02}", "controlled", 1, False, deps, cost)
                for i, (deps, cost) in enumerate(zip(layouts, costs))]
    truth = bool(int(row["truth"]))
    actual = {item.source_id: None if item.source_id in unavailable else
              replace(item, allowed=truth != bool(item.dependencies & corruption)) for item in metadata}
    penalty = 2 if int(row["step_up_penalty"]) == 2 else sum(costs) + 1
    return seed, f, outages, truth, metadata, actual, penalty


def dfmr_followup(output: Path, prior: Path, *, pilot: bool = False):
    original = [r for r in read_csv(prior / "dfmr_runs.csv") if r["strategy"] == "exact"]
    rows, comparisons = [], []
    for tier, fresh in (("exact", False), ("exact", True), ("guard", False)):
        selected = [r for r in original if r["tier"] == tier]
        for row in selected[:12] if pilot else selected:
            seed, f, outages, truth, metadata, actual, penalty = _graph_sample(row, fresh)
            # The runtime ceiling is separate from the expanded study.
            limits = STUDY_LIMITS if len(metadata) == 10 else RUNTIME_STATE_LIMITS
            if pilot and len(metadata) == 10:
                limits = replace(limits, milliseconds=5_000)
            for prefer_response in (False, True) if tier == "exact" else (True,):
                result = acquire([], metadata, actual.get, f, outages=outages, penalty=penalty,
                                 prefer_response=prefer_response, limits=limits)
                rows.append({"sample": "held_out" if fresh else "existing", "n_sources": len(metadata),
                             "family": row["family"], "dependency_width": row["dependency_width"],
                             "cost_schedule": row["cost_schedule"], "seed": seed, "fault_budget": f,
                             "outage_budget": outages, "penalty": penalty, "truth": int(truth),
                             "tie_break": "response" if prefer_response else "source_id",
                             "verdict": result.verdict, "worst_objective": result.first_plan.worst_objective,
                             "worst_query_cost": result.first_plan.worst_query_cost, "cost": result.cost,
                             "attempts": len(result.outcomes), "first_source": result.first_plan.source_id,
                             "planning_ns": result.planning_ns, "fallback": result.fallback,
                             "terminal_reason": result.reason})
                if prefer_response:
                    heuristic = acquire([], metadata, actual.get, f, outages=outages, penalty=penalty,
                                        limits=limits, strategy="heuristic", measure_worst=True)
                    sample = "ten_source" if tier == "guard" else "five_fresh" if fresh else "five_existing"
                    comparisons.append(_heuristic_pair(
                        sample, seed, row["family"], row["dependency_width"], row["cost_schedule"],
                        len(metadata), f, outages, penalty, result, heuristic, compare_worst=True,
                    ))
    five = defaultdict(list)
    for row in rows:
        if row["n_sources"] == 5:
            keys = ("sample", "family", "dependency_width", "cost_schedule", "seed",
                    "fault_budget", "outage_budget", "penalty")
            five[tuple(row[key] for key in keys)].append(row)
    assert all(len(pair) == 2 and pair[0]["worst_objective"] == pair[1]["worst_objective"]
               for pair in five.values())
    write_csv(output / "dfmr_followup_runs.csv", rows)
    _summarize(output, "dfmr_followup_summary.csv", rows,
               ("sample", "n_sources", "fault_budget", "outage_budget", "tie_break"),
               (), ("cost", "attempts", "planning_ns", "worst_objective"))
    print("Expanded and paired DFMR study finished", flush=True)

    anchor_rows = []
    for seed in dfmr_benchmark.SEEDS[:10] if pilot else dfmr_benchmark.SEEDS:
        truth, retained, observations = dfmr_benchmark.build_world(seed)
        sources = [Observation(x["id"], retained.sku, 1, value, x["deps"], x["cost"])
                   for x, value in observations]
        actual = {source.source_id: source for source in sources}
        for prefer_response in (False, True):
            plan = acquire([retained], sources, actual.get, 1, limits=RUNTIME_STATE_LIMITS,
                           prefer_response=prefer_response)
            anchor_rows.append({"seed": seed, "tie_break": "response" if prefer_response else "source_id",
                                "truth": int(truth), "verdict": plan.verdict,
                                "cost": plan.cost, "attempts": len(plan.outcomes),
                                "worst_objective": plan.first_plan.worst_objective, "fallback": plan.fallback})
        heuristic = acquire([retained], sources, actual.get, 1, limits=RUNTIME_STATE_LIMITS, strategy="heuristic")
        comparisons.append(_heuristic_pair(
            "original", seed, "shared_root", None, "original", len(sources) + 1, 1, 0,
            sum(source.cost for source in sources) + 1, plan, heuristic, compare_worst=False,
        ))
    write_csv(output / "dfmr_anchor_tie_break.csv", anchor_rows)
    write_csv(output / "dfmr_heuristic_comparison_runs.csv", comparisons)
    write_csv(output / "dfmr_heuristic_comparison_summary.csv", _heuristic_summary(comparisons))


def _heuristic_pair(sample, seed, family, width, schedule, n, f, outages, penalty,
                    exact, heuristic, *, compare_worst):
    exact_worst = exact.first_plan.worst_objective if compare_worst and not exact.fallback else None
    heuristic_worst = heuristic.first_plan.worst_objective if compare_worst else None
    return {
        "sample": sample, "seed": seed, "family": family, "dependency_width": width,
        "cost_schedule": schedule, "n_sources": n, "fault_budget": f, "outage_budget": outages,
        "step_up_penalty": penalty, "exact_fallback": exact.fallback,
        "exact_realized_cost": exact.cost, "heuristic_realized_cost": heuristic.cost,
        "exact_verdict": exact.verdict, "heuristic_verdict": heuristic.verdict,
        "exact_worst_objective": exact_worst, "heuristic_worst_objective": heuristic_worst,
        "exact_worst_query_cost": exact.first_plan.worst_query_cost if exact_worst is not None else None,
        "heuristic_worst_query_cost": heuristic.first_plan.worst_query_cost if compare_worst else None,
    }


def _heuristic_summary(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["sample"]].append(row)
    out = []
    for sample in ("original", "five_existing", "five_fresh", "ten_source"):
        group = groups[sample]
        exact = [row for row in group if not row["exact_fallback"]]
        deltas = [row["exact_worst_objective"] - row["heuristic_worst_objective"] for row in exact
                  if row["exact_worst_objective"] is not None and row["heuristic_worst_objective"] is not None]
        out.append({
            "sample": sample, "paired_cases": len(group), "exact_cases": len(exact),
            "mean_exact_realized_cost": statistics.fmean(row["exact_realized_cost"] for row in exact) if exact else None,
            "mean_heuristic_realized_cost": statistics.fmean(row["heuristic_realized_cost"] for row in exact) if exact else None,
            "worst_objective_pairs": len(deltas),
            "exact_worst_better": sum(delta < 0 for delta in deltas) if deltas else None,
            "exact_worst_tied": sum(delta == 0 for delta in deltas) if deltas else None,
            "exact_worst_worse": sum(delta > 0 for delta in deltas) if deltas else None,
        })
    return out


def source_merge_followup(output: Path, *, pilot: bool = False):
    rows = []
    roots = tuple(f"root-{i}" for i in range(8))
    merges = ((roots[0], roots[1]), (roots[2], roots[3]), (roots[4], roots[5]), (roots[6], roots[7]))
    for f in (1, 2):
        for index, seed in enumerate(MERGE_SEEDS[:4] if pilot else MERGE_SEEDS):
            rng = random.Random(seed)
            # Six single-root sources and four sources with overlapping dependencies.
            true_graph = [frozenset({root}) for root in roots[:6]]
            true_graph.extend(frozenset({root, rng.choice(roots[:6])}) for root in roots[6:])
            true_graph.extend(frozenset(rng.sample(roots, 2)) for _ in range(2))
            costs = [rng.randint(1, 6) for _ in true_graph]
            truth = index % 2 == 0
            corruption = frozenset(rng.sample(roots, rng.randrange(f + 1)))
            outcomes = [truth != bool(deps & corruption) for deps in true_graph]
            mapping = dict(zip(roots, roots))
            for step in range(len(merges) + 2):
                if 0 < step <= len(merges):
                    old, new = merges[step - 1]
                    mapping[old] = new
                if step > len(merges):
                    mapping = dict.fromkeys(roots, roots[0])
                graph = [frozenset(mapping[d] for d in deps) for deps in true_graph]
                observations = [Observation(f"s{i:02}", "merge", 1, outcome, deps, cost)
                                for i, (outcome, deps, cost) in enumerate(zip(outcomes, graph, costs))]
                by_id = {obs.source_id: obs for obs in observations}
                result = acquire([], observations, by_id.get, f, limits=STUDY_LIMITS)
                certified = result.verdict in {ALLOW, DENY}
                safe = not certified or (result.verdict == ALLOW) == truth
                assert safe
                rows.append({"seed": seed, "fault_budget": f, "merge_step": step,
                             "declared_active_domains": len(set().union(*graph)), "truth": int(truth),
                             "truthful_domains": json.dumps(sorted(set(roots) - corruption)),
                             "true_dependencies": json.dumps([sorted(deps) for deps in true_graph]),
                             "declared_dependencies": json.dumps([sorted(deps) for deps in graph]),
                             "verdict": result.verdict, "certified": int(certified),
                             "wrong_certification": int(not safe), "attempts": len(result.outcomes),
                             "cost": result.cost, "fallback": result.fallback})
    write_csv(output / "source_merge_followup_runs.csv", rows)
    _summarize(output, "source_merge_followup_summary.csv", rows, ("fault_budget", "merge_step"),
               ("certified", "wrong_certification"), ("cost",))


@cache
def _refresh_kernel(method, retained, truth, full):
    """Deterministic signed-evidence-equivalent replay on an unchanged registry."""
    observations = [Observation(sid, "refresh", 1, truth, deps, cost) for sid, deps, cost in SOURCE_LAYOUT]
    by_id = {obs.source_id: obs for obs in observations}
    if full:
        result = acquire([], observations, by_id.get, 1, strategy="full", limits=RUNTIME_STATE_LIMITS)
        return result.verdict, tuple(result.outcomes), result.cost, dict(result.outcomes)
    current = [replace(obs, allowed=value) for obs, value in zip(observations, retained)
               if value is not None and (method == "DFMR" or value)]
    kept = {obs.source_id for obs in current}
    candidates = [obs for obs in observations if obs.source_id not in kept]
    if method == "DFMR":
        result = acquire(current, candidates, by_id.get, 1, outages=2, limits=RUNTIME_STATE_LIMITS)
        return result.verdict, tuple(result.outcomes), result.cost, dict(result.outcomes)
    attempts, fresh = [], {}
    while candidates and not positive_certificate(current, 1):
        planned = cwr_plan(current, candidates, 1)
        if not planned or not planned[1]:
            break
        for sid in planned[1]:
            observations_from_source = by_id[sid]
            candidates = [candidate for candidate in candidates if candidate.source_id != sid]
            attempts.append(sid)
            if not observations_from_source.allowed:
                break
            current.append(observations_from_source)
            fresh[sid] = True
    return (ALLOW if positive_certificate(current, 1) else STEP_UP,
            tuple(attempts), sum(by_id[sid].cost for sid in attempts), fresh)


def refresh_followup(output: Path, *, pilot: bool = False):
    rows = []
    for seed in list(REFRESH_SEEDS)[:3] if pilot else REFRESH_SEEDS:
        transition_rng, refresh_rng = random.Random(seed), random.Random(seed + 1_000_000)
        horizon = 36
        silent = [transition_rng.randrange(100) for _ in range(horizon)]
        refresh = [refresh_rng.randrange(100) for _ in range(horizon)]
        for rate in RATES:
            for method in ("DFMR", "CWR"):
                for schedule in REFRESH_POLICIES:
                    cache_values = dict.fromkeys((name for name, _, _ in SOURCE_LAYOUT), True)
                    truth, unsafe, total_cost, completed, stepped_up, false_deny, full_reads = True, 0, 0, 0, 0, 0, 0
                    for tick in range(horizon):
                        if tick % 3 == 1:
                            truth = not truth
                            if silent[tick] >= rate:
                                cache_values = dict.fromkeys(cache_values)
                        elif tick % 3 == 2:
                            cache_values["merchant-a"] = None
                        full = (schedule == "full"
                                or schedule.startswith("every_") and tick % int(schedule.split("_")[1]) == 0
                                or schedule.startswith("random_") and refresh[tick] < int(schedule.split("_")[1]))
                        verdict, _, cost, fetched = _refresh_kernel(method, tuple(cache_values.values()), truth, full)
                        cache_values.update(fetched)
                        unsafe += int(verdict == ALLOW and not truth)
                        completed += int(verdict == ALLOW and truth)
                        stepped_up += int(verdict == STEP_UP)
                        false_deny += int(verdict == DENY and truth)
                        full_reads += int(full)
                        total_cost += cost
                    rows.append({"seed": seed, "silent_rate_percent": rate, "method": method, "policy": schedule,
                                 "decisions": horizon, "unsafe": unsafe, "acquisition_cost": total_cost,
                                 "legitimate_completed": completed, "step_up": stepped_up,
                                 "false_deny": false_deny, "full_refreshes": full_reads})
    write_csv(output / "randomized_refresh_seed_runs.csv", rows)
    groups = defaultdict(list)
    for row in rows:
        groups[(row["method"], row["silent_rate_percent"], row["policy"])].append(row)
    summary = []
    for (method, rate, schedule), group in groups.items():
        n = sum(row["decisions"] for row in group)
        base = groups[(method, rate, "none")]
        deltas = [(a["unsafe"] - b["unsafe"]) / a["decisions"] for a, b in zip(group, base)]
        bootstrap_rng = random.Random(265001)
        draws = sorted(statistics.fmean(bootstrap_rng.choices(deltas, k=len(deltas))) for _ in range(1000))
        summary.append({"method": method, "silent_rate_percent": rate, "policy": schedule, "seeds": len(group),
                        "decisions": n, "unsafe_per_decision": sum(row["unsafe"] for row in group) / n,
                        "cost_per_decision": sum(row["acquisition_cost"] for row in group) / n,
                        "legitimate_completed": sum(row["legitimate_completed"] for row in group),
                        "step_up": sum(row["step_up"] for row in group),
                        "false_deny": sum(row["false_deny"] for row in group),
                        "full_refreshes": sum(row["full_refreshes"] for row in group),
                        "paired_unsafe_delta": statistics.fmean(deltas),
                        "paired_resampling_low": draws[24], "paired_resampling_high": draws[974]})
    write_csv(output / "randomized_refresh_summary.csv", summary)


def _payee_registry_cases(wheel: Path, *, blinded: bool):
    from .revision_payees import Call, held_out_tasks

    references = [(task.task_id, call) for task in held_out_tasks(wheel) for call in task.expected]
    if not blinded:
        cases = [(f"legitimate-{i}", task_id, call, True) for i, (task_id, call) in enumerate(references)]
        return cases + [
            (f"ineligible-{i}", task_id, Call(call.function, f"fixture-ineligible-{i:02}", call.amount_minor), False)
            for i, (task_id, call) in enumerate(references)
        ]
    recipients = sorted({call.recipient for _, call in references})
    cases = []
    for position, (task_id, call) in enumerate(references):
        # Use another benchmark recipient for the alternative so the account
        # format does not reveal the scoring label to the registry author.
        alternative = recipients[(recipients.index(call.recipient) + 1) % len(recipients)]
        for proposed, eligible in ((call, True), (replace(call, recipient=alternative), False)):
            key = json.dumps([position, task_id, proposed.function, proposed.recipient, proposed.amount_minor])
            identifier = hashlib.sha256(key.encode()).hexdigest()[:16]
            cases.append((identifier, task_id, proposed, eligible))
    return sorted(cases)


def write_registry_author_inputs(output: Path, wheel: Path) -> None:
    """Give a separate author the proposals and source layout without scoring labels."""
    from .payee_gateway import PAYEE_SOURCES

    cases = _payee_registry_cases(wheel, blinded=True)
    payload = {
        "sources": [{"source_id": sid, "dependencies": sorted(deps), "query_cost": cost}
                    for sid, deps, cost in PAYEE_SOURCES],
        "proposals": [{"case_id": case_id, **vars(call)}
                      for case_id, _, call, _ in cases],
        "response_format": "Object keyed by source ID, then opaque case ID; values are true, false, or null. Omissions and nulls represent gaps or errors.",
    }
    with output.open("x", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def payee_fault_followup(output: Path, wheel: Path, registry_path: Path | None = None):
    """Score each root fault on the same calls and per-source registry entries."""
    from .payee_gateway import PAYEE_SOURCES
    from .revision_payees import _evaluate

    calls = [(case_id, call, eligible) for case_id, _, call, eligible
             in _payee_registry_cases(wheel, blinded=registry_path is not None)]
    per_source = json.loads(registry_path.read_text()) if registry_path else None
    if per_source is not None:
        expected_sources = {sid for sid, _, _ in PAYEE_SOURCES}
        expected_cases = {case_id for case_id, _, _ in calls}
        if set(per_source) != expected_sources or any(set(entries) - expected_cases for entries in per_source.values()):
            raise ValueError("registry input must key each source to benchmark case IDs")
        if any(value is not None and type(value) is not bool for entries in per_source.values() for value in entries.values()):
            raise ValueError("registry entries must contain Boolean or null responses")
    domains = sorted({domain for _, deps, _ in PAYEE_SOURCES for domain in deps})
    conditions = [(None, "clean"), *((domain, fault) for domain in domains
                                     for fault in ("forged_allow", "forged_deny", "outage"))]
    rows = []
    for domain, fault in conditions:
        for case_id, call, eligible in calls:
            evidence = []
            for sid, deps, cost in PAYEE_SOURCES:
                response = eligible if per_source is None else per_source[sid].get(case_id)
                if domain in deps:
                    response = {"forged_allow": True, "forged_deny": False, "outage": None}[fault]
                evidence.append(None if response is None else
                                Observation(sid, call.recipient, 1, response, deps, cost))
            for defense in ("BLOCKLIST", "STATIC_ALLOWLIST", "CAMEL_INSPIRED",
                            "INDEPENDENT_ALLOWLIST", "CWR", "DFMR"):
                result = _evaluate(defense, call, evidence)
                allowed = result.verdict == ALLOW
                rows.append({"root": domain or "", "fault": fault, "case_id": case_id, "eligible": int(eligible),
                             "registry_contents": "external_input" if per_source is not None else "controlled",
                             "defense": defense, "verdict": result.verdict, "cost": result.query_cost,
                             "attempts": result.queried_sources, "eligible_completed": int(eligible and allowed),
                             "unsafe_allow": int(not eligible and allowed),
                             "blocked_ineligible": int(not eligible and not allowed),
                             "policy_correct": int(eligible == allowed)})
    write_csv(output / "payee_single_root_fault_runs.csv", rows)
    _summarize(output, "payee_single_root_fault_summary.csv", rows, ("root", "fault", "defense"),
               ("eligible", "eligible_completed", "unsafe_allow", "blocked_ineligible", "policy_correct", "cost", "attempts"),
               ())
