"""Compare exact CWR, residual Greedy, and operational CWR on dense AP2 fixtures."""
from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import sys
import tempfile
import tracemalloc
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import combinations, product
from math import comb
from pathlib import Path

from .ap2_flow import AP2Harness
from .dfmr import Limits
from .evidence import EvidenceNetwork
from .experiment import policy_fixture
from .local_commit import LocalCommit
from .models import ALLOW, STEP_UP, CacheEntry, Decision
from .revision_gateway import (
    CWR_CANDIDATE_LIMIT, CWR_STATE_LIMIT, CWR_TIME_LIMIT_MS, EXACT_CWR_COMPARATOR,
    GREEDY_TIME_LIMIT_MS, GREEDY_WORK_LIMIT, RevisionGateway,
)
from .revision_studies import _cart, write_csv
from .run_revision import AP2_COMMIT, REPO_ROOT, _digest, _git_head, _json, _verify_archive
from .sandbox import PaymentSandbox
from .section6_reproduction.dense_scalability_benchmark import _domains, _gen_dense_instance

ACTIVE_COUNTS = (12, 18, 24, 32, 48, 64)
FAULT_BUDGETS = (1, 2, 3, 4)
CANDIDATE_COUNTS = (14, 22)
SEEDS = (2026112610, 2026112611, 2026112612, 2026112613)
CONFIRMATION_SEEDS = (2026112910, 2026112911, 2026112912, 2026112913)
PROFILES = ("all_available", "two_unavailable", "shared_root")
METHODS = (("exact_cwr", EXACT_CWR_COMPARATOR), ("residual_greedy", "GREEDY"), ("cwr_with_fallback", "CWR"))
CONFIRMATION_METHODS = (*METHODS, ("cwr_without_candidate_trigger", "CWR"))
RETAINED = "retained"
GRID_KEYS = ("active_domain_count", "fault_budget")
Layout = tuple[tuple[str, frozenset[str], int], ...]


@dataclass(frozen=True)
class Case:
    active_domain_count: int
    fault_budget: int
    candidate_count: int
    seed: int
    profile: str

    @property
    def key(self) -> str:
        return f"d{self.active_domain_count}-f{self.fault_budget}-n{self.candidate_count}-{self.seed}-{self.profile}"

    def fixture(self) -> tuple[Layout, frozenset[str]]:
        domains = _domains(self.active_domain_count)
        rng = random.Random(self.seed)
        _, candidates = _gen_dense_instance(rng, domains, max(CANDIDATE_COUNTS))
        shuffled = rng.sample(domains, len(domains))
        anchor_count = max(FAULT_BUDGETS)
        groups = [frozenset(shuffled[i::anchor_count + 1]) for i in range(anchor_count + 1)]
        sources = [(RETAINED, groups[0], 1)]
        for i, candidate in enumerate(candidates[:self.candidate_count]):
            deps = groups[i + 1] if i < anchor_count else candidate.dependencies
            sources.append((f"candidate-{i:02d}", deps, candidate.cost))
        if self.profile == "shared_root":
            root = shuffled[0]
            sources = [(sid, deps | {root}, cost) for sid, deps, cost in sources]
        unavailable = frozenset()
        if self.profile == "two_unavailable":
            # One outage removes an anchor. The other removes a distinct candidate.
            removed_anchor = rng.randrange(anchor_count)
            other = rng.choice([i for i in range(min(CANDIDATE_COUNTS)) if i != removed_anchor])
            unavailable = frozenset({f"candidate-{removed_anchor:02d}", f"candidate-{other:02d}"})
        return tuple(sources), unavailable


def _configure(network: EvidenceNetwork, layout: Layout, unavailable: frozenset[str]) -> None:
    # The fixture driver changes the topology and cost schedule between requests.
    # No cache survives these changes, and all three modes share the next scoped cache.
    with network.registry.lock:
        for sid, deps, cost in layout:
            network.registry.update(sid, dependencies=deps)
            network.sources[sid].cost = cost
            network.sources[sid].available = sid not in unavailable


def _verify_completion(decision: Decision, f: int) -> None:
    if not decision.payment_effect:
        if decision.verdict != STEP_UP or decision.commit_status == "completed":
            raise AssertionError(f"unexpected non-completion: {decision.verdict}, {decision.commit_status}")
        return
    if decision.verdict != ALLOW or decision.commit_status != "completed" or not decision.ap2_verified:
        raise AssertionError("the sandbox effect must have a verified, committed ALLOW")
    witnesses = [obs.dependencies for obs in decision.attestations if obs.allowed and obs.signature_valid]
    domains = sorted(set().union(*witnesses))
    # Independent, bounded search for a corruption set hitting all witnesses.
    for size in range(min(f, len(domains)) + 1):
        for hypothesis in combinations(domains, size):
            corrupted = set(hypothesis)
            if all(corrupted & deps for deps in witnesses):
                raise AssertionError("committed operation lacks a positive certificate")


def _measure(gateway, harness, policy, cache, defense, operation, sku, *, allocator=False):
    cart = _cart(operation, sku)
    bundle = harness.issue(cart, policy, bind_quote=True)
    if not allocator:
        return gateway.authorize(defense, cart, bundle, cache), None
    tracemalloc.start()
    try:
        decision = gateway.authorize(defense, cart, bundle, cache)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return decision, peak


def _case_rows(case, layout, unavailable, network, coordinator, payment, harness, policy, methods, *, state_limits_only):
    _configure(network, layout, unavailable)
    gateway = RevisionGateway(network, payment, harness, coordinator, fault_budget=case.fault_budget,
                              state_limits_only=state_limits_only)
    prior_gateway = RevisionGateway(network, payment, harness, coordinator, fault_budget=case.fault_budget,
                                    cwr_candidate_limit=CWR_CANDIDATE_LIMIT, state_limits_only=state_limits_only)
    scope = coordinator.snapshot().scope
    obs = network.fetch(RETAINED, case.key, scope=scope)
    if obs is None or not obs.allowed or not network.verifies(obs, RETAINED, case.key, scope):
        raise RuntimeError(f"retained cache setup failed for {case.key}")
    cache = {RETAINED: CacheEntry(obs, 0)}
    domains = set().union(*(deps for _, deps, _ in layout))
    if len(domains) != case.active_domain_count:
        raise AssertionError(f"incorrect active domain count for {case.key}")
    hypotheses = sum(comb(len(domains), k) for k in range(case.fault_budget + 1))
    fixture = dict(vars(case), case_id=case.key, estimated_hypotheses=hypotheses,
                   mean_domains_per_source=round(statistics.fmean(len(deps) for _, deps, _ in layout), 5),
                   unavailable_candidates="|".join(sorted(unavailable)),
                   layout=json.dumps([(sid, sorted(deps), cost) for sid, deps, cost in layout]))
    # Rotate the method order across seeds within a cell.
    start = (case.seed % 10) % len(methods)
    order = methods[start:] + methods[:start]
    timed = {}
    for method, defense in order:
        decision, _ = _measure(prior_gateway if method == "cwr_with_fallback" else gateway,
                               harness, policy, cache, defense, f"{case.key}-{method}-time", case.key)
        _verify_completion(decision, case.fault_budget)
        if case.profile == "shared_root" and decision.payment_effect:
            raise AssertionError("a shared root can corrupt all positive witnesses")
        timed[method] = decision
    rows = []
    for method, defense in order:
        decision = timed[method]
        profiled, peak = _measure(prior_gateway if method == "cwr_with_fallback" else gateway,
                                  harness, policy, cache, defense,
                                  f"{case.key}-{method}-memory", case.key, allocator=True)
        _verify_completion(profiled, case.fault_budget)
        same_path = (profiled.verdict, profiled.terminal_reason, profiled.fallback, profiled.queried_sources) == (
            decision.verdict, decision.terminal_reason, decision.fallback, decision.queried_sources
        )
        rows.append(dict(fixture, method=method, verdict=decision.verdict, terminal_reason=decision.terminal_reason,
                         fallback_reason=decision.fallback, completed=int(decision.payment_effect),
                         attempts=len(decision.queried_sources), usable_attestations=decision.usable_attestations,
                         acquisition_cost=decision.query_cost, planning_ns=decision.planning_ns,
                         loopback_elapsed_ms=round(decision.latency_ms, 6),
                         allocator_peak_bytes=peak, allocator_path_matches=int(same_path),
                         allocator_verdict=profiled.verdict, allocator_terminal_reason=profiled.terminal_reason,
                         allocator_fallback_reason=profiled.fallback,
                         allocator_attempts=len(profiled.queried_sources),
                         allocator_acquisition_cost=profiled.query_cost,
                         query_order="|".join(decision.queried_sources),
                         allocator_query_order="|".join(profiled.queried_sources)))
    return rows


def _study(pilot: bool, methods=METHODS, *, fresh=False) -> list[dict]:
    rows = []
    if pilot:
        active_counts, budgets, seeds = (12, 24, 64), (1, 3, 4), SEEDS[:1]
    else:
        active_counts, budgets, seeds = ACTIVE_COUNTS, FAULT_BUDGETS, SEEDS
    if fresh:
        seeds = CONFIRMATION_SEEDS[:len(seeds)]
    policy, harness = policy_fixture(), AP2Harness()
    for n in CANDIDATE_COUNTS:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            first_case = Case(active_counts[0], budgets[0], n, seeds[0], PROFILES[0])
            layout, _ = first_case.fixture()
            with EvidenceNetwork(list(layout)) as network, PaymentSandbox(tmp / "receipts.db") as payment:
                coordinator = LocalCommit(tmp / "commits.db", network.registry, policy, {"USD": 10_000_000})
                start = len(rows)
                for active, f, seed, profile in product(active_counts, budgets, seeds, PROFILES):
                    case = Case(active, f, n, seed, profile)
                    layout, unavailable = case.fixture()
                    rows.extend(_case_rows(case, layout, unavailable, network, coordinator, payment, harness, policy, methods,
                                           state_limits_only=fresh))
                batch = rows[start:]
                expected_receipts = sum(r["completed"] + (r["allocator_verdict"] == ALLOW) for r in batch)
                if payment.effect_count != expected_receipts:
                    raise AssertionError("sandbox receipts do not match recorded completions")
            print(f"Completed dense cases with {n} candidates", flush=True)
    return rows


def _group(rows, keys):
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[key] for key in keys)].append(row)
    return groups


def _distribution(values, field):
    values = sorted(values)
    if not values:
        return {f"{stat}_{field}": None for stat in ("mean", "median", "p95", "max")}
    return {f"mean_{field}": round(statistics.fmean(values), 5),
            f"median_{field}": statistics.median(values),
            f"p95_{field}": values[(95 * len(values) - 1) // 100], f"max_{field}": values[-1]}


def _summary(rows, keys):
    output = []
    for group, values in sorted(_group(rows, keys).items()):
        completions = [r for r in values if r["completed"]]
        samples = [r for r in values if r["allocator_path_matches"]]
        result = dict(zip(keys, group), instances=len(values), completed=len(completions),
                      step_up=sum(r["verdict"] == STEP_UP for r in values),
                      fallback_triggered=sum(bool(r["fallback_reason"]) for r in values),
                      hypothesis_cap=sum(r["terminal_reason"] == "hypothesis_cap" for r in values),
                      allocator_matched_samples=len(samples))
        for field in ("attempts", "acquisition_cost", "planning_ns", "loopback_elapsed_ms"):
            result |= _distribution([r[field] for r in values], field)
        result |= _distribution([r["acquisition_cost"] for r in completions], "completed_acquisition_cost")
        result |= _distribution([r["allocator_peak_bytes"] for r in samples], "allocator_peak_bytes")
        output.append(result)
    return output


def _pairs(rows, methods_list):
    pairs = []
    for _, values in _group(rows, ("case_id",)).items():
        methods = {r["method"]: r for r in values}
        if len(values) != len(methods_list) or methods.keys() != {method for method, _ in methods_list}:
            raise AssertionError("dense instance is missing a paired method result")
        exact = methods["exact_cwr"]
        for name, _ in methods_list[1:]:
            other = methods[name]
            both = exact["completed"] and other["completed"]
            delta = other["acquisition_cost"] - exact["acquisition_cost"]
            if both and exact["profile"] == "all_available" and delta < 0:
                raise AssertionError("exact all-positive CWR exceeded a completed comparator cost")
            paired_peak = exact["allocator_path_matches"] and other["allocator_path_matches"]
            pairs.append({key: exact[key] for key in ("case_id", *GRID_KEYS, "candidate_count", "seed", "profile")} | {
                "comparator": name, "exact_completed": exact["completed"], "comparator_completed": other["completed"],
                "both_completed": int(both), "fallback_reason": other["fallback_reason"],
                "comparator_minus_exact_cost": delta if both else None,
                "comparator_minus_exact_attempts": other["attempts"] - exact["attempts"] if both else None,
                "comparator_minus_exact_planning_ns": other["planning_ns"] - exact["planning_ns"],
                "comparator_minus_exact_allocator_bytes": (
                    other["allocator_peak_bytes"] - exact["allocator_peak_bytes"] if paired_peak else None
                ),
            })
    return pairs


def _export(output, rows, methods):
    write_csv(output / "dense_cwr_runs.csv", rows)
    write_csv(output / "dense_cwr_by_domain_and_fault.csv", _summary(rows, (*GRID_KEYS, "method")))
    write_csv(output / "dense_cwr_by_fixture.csv",
              _summary(rows, (*GRID_KEYS, "candidate_count", "profile", "method")))
    keys = (*GRID_KEYS, "candidate_count", "profile", "method", "terminal_reason", "fallback_reason")
    write_csv(output / "dense_cwr_reason_counts.csv", [
        dict(zip(keys, group), count=len(values)) for group, values in sorted(_group(rows, keys).items())
    ])
    pairs = _pairs(rows, methods)
    write_csv(output / "dense_cwr_pairs.csv", pairs)
    keys = (*GRID_KEYS, "comparator")
    paired_summary = []
    for group, values in sorted(_group(pairs, keys).items()):
        completed = [r for r in values if r["both_completed"]]
        diffs = Counter((r["comparator_minus_exact_cost"] > 0) - (r["comparator_minus_exact_cost"] < 0)
                        for r in completed)
        paired_summary.append(dict(zip(keys, group), cases=len(values), both_completed=len(completed),
                                   exact_only=sum(r["exact_completed"] and not r["comparator_completed"] for r in values),
                                   comparator_only=sum(r["comparator_completed"] and not r["exact_completed"] for r in values),
                                   exact_lower_cost=diffs[1], cost_tie=diffs[0], comparator_lower_cost=diffs[-1])
                              | _distribution([r["comparator_minus_exact_cost"] for r in completed], "cost_delta"))
    write_csv(output / "dense_cwr_paired_summary.csv", paired_summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--confirm-removal", action="store_true",
                        help="Use fresh seeds and compare both trigger settings with deterministic state limits.")
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if output.is_relative_to(REPO_ROOT / "results"):
        parser.error("choose a new directory outside the submitted results tree")
    archive = _verify_archive(REPO_ROOT)
    output.mkdir(parents=True, exist_ok=False)
    started = datetime.now(timezone.utc).isoformat()
    methods = CONFIRMATION_METHODS if args.confirm_removal else METHODS
    rows = _study(args.pilot, methods, fresh=args.confirm_removal)
    _export(output, rows, methods)
    if _verify_archive(REPO_ROOT) != archive:
        raise RuntimeError("submitted results changed during the dense comparison")
    sources = sorted((REPO_ROOT / "src/cape_artifact").rglob("*.py"))
    _json(output / "run_manifest.json", {
        "run_id": output.name, "started_utc": started, "finished_utc": datetime.now(timezone.utc).isoformat(),
        "pilot": args.pilot, "python": sys.version, "platform": platform.platform(),
        "ap2_sdk_commit": AP2_COMMIT, "working_tree_base_commit": _git_head(REPO_ROOT),
        "submitted_results_verified": len(archive),
        "paired_instances": len(rows) // len(methods), "modes": dict(methods),
        "fresh_confirmation": args.confirm_removal,
        "active_domain_counts": sorted({r["active_domain_count"] for r in rows}),
        "fault_budgets": sorted({r["fault_budget"] for r in rows}),
        "seeds": sorted({r["seed"] for r in rows}), "candidate_counts": CANDIDATE_COUNTS, "profiles": PROFILES,
        "limits": {"shared_hypotheses": Limits().hypotheses, "operational_cwr_candidates": CWR_CANDIDATE_LIMIT,
                   "exact_search_states": CWR_STATE_LIMIT, "exact_search_ms": None if args.confirm_removal else CWR_TIME_LIMIT_MS,
                   "greedy_hypothesis_comparisons": GREEDY_WORK_LIMIT, "greedy_selection_ms": None if args.confirm_removal else GREEDY_TIME_LIMIT_MS},
        "exact_comparator": "Same exact search and certificate bounds; bypasses the operational candidate-count trigger and has no fallback.",
        "measurements": {
            "acquisition_cost": "Sum of attempted source costs after common cache priming, including unavailable replies.",
            "planning_ns": "Elapsed planner and certificate time measured by the gateway outside evidence HTTP and local commit.",
            "allocator_peak_bytes": "Python allocations during a separate complete gateway request. Includes local server threads. Summary uses only requests reproducing the timed outcome and query path.",
            "fallback_reason": "Runtime CWR switch from exact search to residual Greedy. The hypothesis cap is a terminal guard shared by all modes.",
            "profiles": "Legitimate product in all cases. Partition witnesses ensure potential certification in the all-available case; shared-root cases intentionally lack independence. Layout, cost and outage schedule are fixed across fault budgets, and candidate sets are nested.",
        },
        "source_sha256": {str(p.relative_to(REPO_ROOT)): _digest(p) for p in sources},
        "output_sha256": {p.name: _digest(p) for p in sorted(output.iterdir())},
    })
    print(output, flush=True)


if __name__ == "__main__":
    main()
