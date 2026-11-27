"""Run the matched exact-versus-heuristic evaluations in revision Package C."""
from __future__ import annotations

import argparse
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .dfmr import Limits, acquire
from .models import ALLOW, STEP_UP, Observation
from .revision_archive import read_csv
from .revision_gateway import CWR_STATE_LIMIT, GREEDY_WORK_LIMIT
from .revision_studies import DFMR_SEEDS, ap2_study, dfmr_study, factorial_study, summarize, write_csv
from .run_revision import REPO_ROOT, _digest, _git_head, _json, _verify_archive
from .section6_reproduction import dfmr_benchmark as anchor
from .section6_reproduction.factorial_workload import SEEDS as FACTORIAL_SEEDS

STRATEGIES = ("full", "fixed_order", "sequential", "heuristic", "exact")
EXPECTED_IN_MODEL = "within_model"


def _anchor_study(output: Path, pilot: bool) -> None:
    rows = []
    for seed in anchor.SEEDS[:8] if pilot else anchor.SEEDS:
        truth, retained, observations = anchor.build_world(seed)
        actual = {
            spec["id"]: Observation(spec["id"], retained.sku, 1, value, spec["deps"], spec["cost"])
            for spec, value in observations
        }
        for strategy in STRATEGIES:
            result = acquire([retained], list(actual.values()), actual.__getitem__, anchor.FAULT_BUDGET,
                             strategy=strategy, measure_worst=True, limits=Limits(milliseconds=None))
            rows.append({"seed": seed, "strategy": strategy, "truth": int(truth), "verdict": result.verdict,
                         "terminal_reason": result.reason, "fallback": result.fallback,
                         "attempts": len(result.outcomes), "cost": result.cost, "planning_ns": result.planning_ns,
                         "worst_query_cost": result.first_plan.worst_query_cost,
                         "worst_objective": result.first_plan.worst_objective,
                         "unsafe_allow": int(result.verdict == ALLOW and not truth),
                         "legitimate_completed": int(result.verdict == ALLOW and truth)})
    write_csv(output / "dfmr_original_anchor_runs.csv", rows)
    summarize(output, "dfmr_original_anchor_summary.csv", rows, ("strategy",),
              ("attempts", "cost", "legitimate_completed", "unsafe_allow"))


def _paired(rows, keys, strategies, exact, comparators, *, dfmr=False):
    unique = {}
    for row in rows:
        key = tuple(row[k] for k in keys) + (row["strategy"],)
        if key in unique:
            raise ValueError(f"duplicate paired sample: {key}")
        unique[key] = row
    pairs = []
    for key in dict.fromkeys(k[:-1] for k in unique):
        a = unique[key + (exact,)]
        for strategy in comparators:
            b = unique[key + (strategy,)]
            row = dict(zip(keys, key)) | {
                "exact": exact, "comparator": strategy,
                "exact_verdict": a["verdict"], "comparator_verdict": b["verdict"],
                "exact_reason": a["terminal_reason"], "comparator_reason": b["terminal_reason"],
                "attempt_delta": int(a["attempts"]) - int(b["attempts"]),
                "cost_delta": int(a["cost"]) - int(b["cost"]),
                "legitimate_completion_delta": int(a["legitimate_completed"]) - int(b["legitimate_completed"]),
                "exact_planning_ns": int(a["planning_ns"]), "comparator_planning_ns": int(b["planning_ns"]),
            }
            if dfmr:
                row |= {
                    "exact_fallback": a["fallback"], "comparator_fallback": b["fallback"],
                    "worst_objective_delta": (int(a["worst_objective"]) - int(b["worst_objective"]))
                    if a["worst_objective"] and b["worst_objective"] else None,
                    "worst_query_cost_delta": (int(a["worst_query_cost"]) - int(b["worst_query_cost"]))
                    if a["worst_query_cost"] and b["worst_query_cost"] else None,
                }
            pairs.append(row)
    assert len(unique) == len(pairs) * len(strategies) // len(comparators)
    return pairs


def _metrics(rows, keys):
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[key] for key in keys)].append(row)
    out = []
    for group, values in groups.items():
        result = dict(zip(keys, group)) | {"operations": len(values)}
        for verdict in ("ALLOW", "DENY", STEP_UP):
            result[verdict.lower()] = sum(row["verdict"] == verdict for row in values)
        for field in ("unsafe_allow", "legitimate_completed"):
            result[field] = sum(int(row[field]) for row in values)
        for field in ("attempts", "cost", "planning_ns", "allocator_peak_bytes", "loopback_elapsed_ms",
                      "worst_query_cost", "worst_objective"):
            numbers = sorted(float(row[field]) for row in values if row.get(field))
            result[f"{field}_measured"] = len(numbers)
            result[f"mean_{field}"] = round(statistics.fmean(numbers), 6) if numbers else None
            result[f"p95_{field}"] = numbers[(95 * len(numbers) - 1) // 100] if numbers else None
            result[f"max_{field}"] = numbers[-1] if numbers else None
        out.append(result)
    return out


def _summaries(output):
    factorial = read_csv(output / "factorial_runs.csv")
    ap2 = read_csv(output / "ap2_runs.csv")
    dfmr = read_csv(output / "dfmr_runs.csv")
    write_csv(output / "factorial_paired.csv", _paired(
        factorial, ("family", "case", "seed", "attack"), ("FULL", "AFFECTED", "RESIDUAL", "GREEDY", "CWR"),
        "CWR", ("FULL", "AFFECTED", "RESIDUAL", "GREEDY")))
    dfmr_keys = ("tier", "family", "dependency_width", "active_domains", "fault_budget", "seed",
                 "cost_schedule", "outage_budget", "step_up_penalty", "certification_stratum")
    write_csv(output / "dfmr_paired.csv", _paired(
        dfmr, dfmr_keys, STRATEGIES, "exact", STRATEGIES[:-1], dfmr=True))
    for row in dfmr:
        row["penalty_profile"] = "low" if row["step_up_penalty"] == "2" else "above_total_query_cost"
    write_csv(output / "dfmr_by_graph.csv", _metrics(
        dfmr, ("tier", "family", "dependency_width", "active_domains", "fault_budget", "strategy")))
    write_csv(output / "dfmr_certification_strata.csv", _metrics(
        dfmr, ("tier", "certification_stratum", "penalty_profile", "strategy")))
    write_csv(output / "ap2_totals.csv", _metrics(
        ap2, ("strategy", "certificate_rule")))
    write_csv(output / "factorial_totals.csv", _metrics(
        factorial, ("strategy",)))
    dense = [row for row in dfmr if row["tier"] != "exact" and row["strategy"] in {"exact", "heuristic", "full"}]
    write_csv(output / "dfmr_guard_outcomes.csv", _metrics(
        dense, ("tier", "family", "dependency_width", "active_domains", "fault_budget",
                "strategy", "fallback", "terminal_reason")))
    assert not any(int(r["unsafe_allow"]) for r in ap2 if r["assumption_status"] == EXPECTED_IN_MODEL)
    assert not any(int(r["unsafe_allow"]) for r in dfmr)
    checked = [r for r in dfmr if r["exact_oracle_checked"] == "1"]
    assert checked and all(r["strategy"] == "exact" for r in checked)
    return len(checked)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if output.is_relative_to(REPO_ROOT / "results"):
        parser.error("choose a new directory outside the submitted results tree")
    archive = _verify_archive(REPO_ROOT)
    output.mkdir(parents=True, exist_ok=False)
    started = datetime.now(timezone.utc).isoformat()
    files = [*sorted((REPO_ROOT / "src/cape_artifact").rglob("*.py")),
             *sorted((REPO_ROOT / "tests").glob("test_*revision*.py")), REPO_ROOT / "requirements-revision.txt"]

    print("Running factorial CWR comparisons", flush=True)
    factorial_study(output, pilot=args.pilot, package_c=True)
    print("Running matched AP2 comparisons", flush=True)
    ap2_study(output, pilot=args.pilot, package_c=True, state_limits_only=True)
    ap2_study(output, pilot=True, package_c=True, allocator_pass=True, state_limits_only=True)
    print("Running DFMR graph comparisons and independent oracle", flush=True)
    dfmr_study(output, pilot=args.pilot, package_c=True, state_limits_only=True)
    print("Running the original cheap shared-root workload", flush=True)
    _anchor_study(output, args.pilot)
    oracle_checks = _summaries(output)
    if _verify_archive(REPO_ROOT) != archive:
        raise ValueError("submitted results changed during the planning comparisons")
    _json(output / "run_manifest.json", {
        "run_id": output.name, "pilot": args.pilot, "started_utc": started,
        "finished_utc": datetime.now(timezone.utc).isoformat(), "python": sys.version,
        "working_tree_base_commit": _git_head(REPO_ROOT), "submitted_results_verified": len(archive),
        "factorial_seeds": FACTORIAL_SEEDS[:1] if args.pilot else FACTORIAL_SEEDS,
        "dfmr_seeds": DFMR_SEEDS[:1] if args.pilot else DFMR_SEEDS,
        "original_anchor_worlds": 8 if args.pilot else len(anchor.SEEDS),
        "ap2_repetitions": 1 if args.pilot else 20,
        "exact_dfmr_oracle_checks": oracle_checks,
        "limits": {"dfmr": vars(Limits(milliseconds=None)), "cwr_candidates": None, "cwr_states": CWR_STATE_LIMIT,
                   "cwr_wall_ms": None, "greedy_hypothesis_comparisons": GREEDY_WORK_LIMIT,
                   "greedy_wall_ms": None},
        "timing": {"planning_ns": "planner and certificate elapsed time, excludes evidence HTTP and commit",
                   "ap2_loopback_elapsed_ms": "request elapsed time, excludes mandate issuance and cache priming",
                   "allocator_peak_bytes": "Python allocation peak from a separate tracemalloc pass; AP2 includes loopback server threads",
                   "worst_costs": "feasible policy-tree maxima in modeled units; distinct from observed maxima"},
        "source_sha256": {str(p.relative_to(REPO_ROOT)): _digest(p) for p in files},
        "output_sha256": {p.name: _digest(p) for p in sorted(output.iterdir())},
    })
    print(output, flush=True)


if __name__ == "__main__":
    main()
