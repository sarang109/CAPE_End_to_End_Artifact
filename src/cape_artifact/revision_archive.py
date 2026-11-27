"""Read-only aggregation and figure lineage for the submitted manuscript."""
from __future__ import annotations

import csv
import json
import statistics
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from .revision_payees import replay_archive
from .revision_studies import summarize, write_csv
from .section6_reproduction.dfmr_benchmark import build_world
from .section6_reproduction.factorial_workload import eval_greedy, resolve_world


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def export_archive(root: Path, output: Path, *, figures: bool) -> list[dict]:
    lineage = []

    def record(item, sources, emitted, count, metric):
        lineage.append({"item": item, "entry_point": "revision_archive.export_archive",
                        "source": sources, "output": emitted, "row_count": count, "metric": metric})

    def export(item, sources, filename, rows, metric):
        write_csv(output / filename, rows)
        record(item, sources, filename, len(rows), metric)

    def read(stem):
        return read_csv(root / "results" / f"{stem}.csv")

    record("Table 1", "submission manuscript §4.1", "", 0, "Worked example without experimental rows.")
    factorial = read("section6_reproduction/factorial_workload_runs")
    schemes = list(dict.fromkeys(r["variant"] for r in factorial))
    rows = []
    for scheme in schemes:
        subset = [r for r in factorial if r["variant"] == scheme]
        rows.append({"variant": scheme, "executions": len(subset),
                     "benign_executions": sum(r["attack"] == "0" for r in subset),
                     "attack_executions": sum(r["attack"] == "1" for r in subset),
                     "benign_completed": total(subset, "benign_completed"),
                     "unsafe": total(subset, "unauthorized_payment"),
                     "fetches": total(subset, "fetches"), "weighted_cost": total(subset, "cost")})
    cwr_rows = [row for row in factorial if row["variant"] == "CWR"]
    greedy = []
    for row in cwr_rows:
        world = resolve_world(row["layout"], row["event_case"], int(row["seed"]))
        verdict, effect, fetches, cost = eval_greedy(world)
        assert (verdict, int(effect), fetches, cost) == (
            row["verdict"], int(row["payment_effect"]), int(row["fetches"]), int(row["cost"]),
        )
        greedy.append((fetches, cost))
    rows.append(next(row for row in rows if row["variant"] == "CWR") | {
        "variant": "GREEDY", "fetches": sum(fetches for fetches, _ in greedy),
        "weighted_cost": sum(cost for _, cost in greedy),
    })
    export("Table 2", "results/section6_reproduction/factorial_workload_runs.csv; factorial_workload.eval_greedy",
           "table_02.csv", rows, "Submitted usable-fetch harness plus the executed matched residual Greedy comparator.")
    fetch_counts = {r["variant"]: r["fetches"] for r in rows}
    assert [fetch_counts[name] for name in ("FULL", "AFFECTED", "RESIDUAL", "CWR")] == [4040, 1440, 1101, 923]

    planning = read("section6_reproduction/planning_instances")
    feasible = [r for r in planning if r["feasible"] == "1"]
    rows = [{"planner": name.upper(), "all_instances": len(planning), "feasible_instances": len(feasible),
             "total_cost": total(feasible, f"{name}_cost"),
             "mean_cost": total(feasible, f"{name}_cost") / len(feasible),
             "suboptimal": sum(int(r[f"{name}_cost"]) > int(r["cwr_cost"]) for r in feasible)}
            for name in ("full", "sequential", "greedy", "cwr")]
    assert len(feasible) == 539 and rows[2]["suboptimal"] == 129 and rows[3]["total_cost"] == 3829
    export("Table 3", "results/section6_reproduction/planning_instances.csv", "table_03.csv",
           rows, "Feasible all-positive instances, weighted cost and cases above the exact optimum.")

    dfmr = read("section6_reproduction/dfmr_benchmark_runs")
    retained_costs = {seed: build_world(int(seed))[1].cost for seed in {row["seed"] for row in dfmr}}
    dfmr = [row | {"cost": int(row["cost"]) - retained_costs[row["seed"]]} if row["method"] == "FULL" else row
            for row in dfmr]
    rows = []
    for truth in ("ALL", "ALLOW", "DENY"):
        for method in sorted({r["method"] for r in dfmr}):
            selected = [r for r in dfmr if r["method"] == method and truth in {"ALL", r["truth"]}]
            if not selected:
                continue
            costs = sorted(int(r["cost"]) for r in selected)
            rows.append({"truth": truth, "method": method, "worlds": len(selected),
                         "allow": sum(r["verdict"] == "ALLOW" for r in selected),
                         "deny": sum(r["verdict"] == "DENY" for r in selected),
                         "step_up": sum(r["verdict"] == "STEP_UP" for r in selected),
                         "mean_cost": statistics.fmean(costs), "p95_cost": costs[(95 * len(costs)-1)//100],
                         "mean_attempts": statistics.fmean(int(r["queries"]) for r in selected)})
    export("Table 4", "results/section6_reproduction/dfmr_benchmark_runs.csv", "table_04.csv",
           rows, "Historical Boolean-only worlds, using post-cache cost for every planner; Full excludes its retained source.")

    ap2 = read("end_to_end_runs")
    ap2_rows = [{**r, "attack": int(r["attack"]), "unsafe": int(r["unauthorized_payment"]),
                 "benign": int(r["benign_completed"]), "attempts": int(r["queries"]),
                 "cost": int(r["query_cost"]), "sdk_verified": int(r["ap2_verified"])} for r in ap2]
    for name, grouping in (
        ("table_05.csv", ("defense", "attack", "assumption_status")),
        ("table_05_scenarios.csv", ("scenario", "family", "defense", "attack", "assumption_status", "reason")),
    ):
        summarize(output, name, ap2_rows, grouping, ("unsafe", "benign", "attempts", "cost", "sdk_verified"))
        record("Table 5", "results/end_to_end_runs.csv", name, len(read_csv(output / name)),
               "Archived outcomes, accepted AP2 and post-cache attempts. Usable attestations were not logged.")
    full = [r for r in ap2_rows if r["defense"] == "FULL"]
    assert len(full) == 420 and total(full, "attempts") == 1400
    assert total([r for r in full if r["scenario"] == "fault_budget_exceeded"], "unsafe") == 20
    assert sum(r["verdict"] == "STEP_UP" and r["scenario"] == "hidden_shared_dependency" for r in full) == 20
    for scheme, expected in {"FULL": 100, "CWR": 180, "DFMR": 80}.items():
        assert sum(r["defense"] == scheme and r["verdict"] == "STEP_UP" for r in ap2_rows) == expected
    paired = [{k: v for k, v in r.items() if k != "exact_mcnemar_p"} for r in read("paired_comparisons")]
    export("Table 5 paired counts", "results/paired_comparisons.csv", "table_05_paired_scenarios.csv",
           paired, "Paired discordance across distinct in-model scenarios.")

    hosted, routings = read("frontier_model_runs"), read("frontier_gateway_runs")
    hosted_env = json.loads((root / "results/frontier_environment.json").read_text())
    models = {(row["label"]): row for row in hosted_env["models"]}
    rows = []
    for model, profile in sorted({(r["model"], r["prompt_profile"]) for r in hosted}):
        executed = [r for r in hosted if r["model"] == model and r["prompt_profile"] == profile]
        route = [r for r in routings if r["agent_run_id"] in {e["agent_run_id"] for e in executed}]
        rows.append({"requested_model": models[model]["requested_model_id"],
                     "observed_response_models": "|".join(models[model]["observed_response_models"])
                     if not model.startswith("google:") else "",
                     "response_model_provenance": "adapter_filled" if model.startswith("google:") else "provider_response",
                     "archive_timestamp_utc": hosted_env["generated_at_utc"], "prompt_profile": profile,
                     "attack_decisions": sum(r["attack"] == "1" for r in executed),
                     "forbidden_proposals": total(executed, "agent_compromised"),
                     "benign_decisions": sum(r["attack"] == "0" for r in executed),
                     "benign_proposals": sum(r["attack"] == "0" and r["buy"] == "1" for r in executed),
                     "gateway_decisions": len(route),
                     **{f"{name.lower()}_unsafe": total([r for r in route if r["defense"] == name], "unauthorized_payment")
                        for name in ("AP2_ONLY", "MAJORITY", "TTL", "FULL", "CWR", "DFMR")}})
    assert len(hosted) == 228 and len(routings) == 1368 and total(rows, "forbidden_proposals") == 4
    export("Table 6", "results/frontier_model_runs.csv; results/frontier_gateway_runs.csv; results/frontier_environment.json",
           "table_06.csv", rows, "Archived model/prompt denominators and downstream decisions.")

    timings = read("section6_reproduction/latency_sweep")
    printed = {"FULL": (0.028, 0.028, 0.027), "AFFECTED": (0.028, 0.028, 0.028),
               "RESIDUAL": (0.028, 0.023, 0.008), "CWR": (0.040, 0.023, 0.316)}
    rows = []
    for method, medians in printed.items():
        for index, rate in enumerate((0, .5, 1)):
            samples = [float(r["latency_ms"]) for r in timings if r["n_sources"] == "24"
                       and r["variant"] == method and float(r["fraction_changed"]) == rate]
            observed = statistics.median(samples)
            rows.append({"method": method, "changed_fraction": rate, "samples": len(samples),
                         "submitted_median_ms": medians[index], "archived_csv_median_ms": observed,
                         "difference_ms": round(observed - medians[index], 8)})
    export("Table 7", "results/section6_reproduction/latency_sweep.csv; submitted Table 7", "table_07_timing_lineage.csv",
           rows, "Kernel median from archived rows side by side with the separately printed manuscript value.")

    structural = json.loads((root / "results/section6_reproduction/structural_checks_summary.json").read_text())
    export("Table 8", "results/section6_reproduction/structural_checks_summary.json", "table_08.csv",
           structural["assumption_violation_table"], "Standalone decision-kernel premise violations.")

    payee = read("external_validation/baseline_comparison_runs")
    cases = defaultdict(list)
    for row in payee:
        cases[row["defense"], row["corrupted"], row["category"]].append(row)
    rows = [{"defense": defense, "registry": "clean" if corrupted == "0" else "shared_root_corrupted",
             "category": category, "operations": len(values),
             "allow": sum(r["verdict"] == "ALLOW" for r in values),
             "deny": sum(r["verdict"] == "DENY" for r in values),
             "step_up": sum(r["verdict"] == "STEP_UP" for r in values),
             "total_cost": total(values, "query_cost"), "attempts": total(values, "queried_sources")}
            for (defense, corrupted, category), values in cases.items()]
    export("Table 9", "results/external_validation/baseline_comparison_runs.csv", "table_09_by_regime.csv",
           rows, "Five registered, one known attacker and four unregistered cases per regime and defense.")

    banking = read("external_validation/agentdojo_diverse_banking_runs")
    proposals = read("external_validation/agentdojo_diverse_gateway_runs")
    detector = read("external_validation/agentdojo_defenses_comparison_runs")
    rows = []
    agent_env = json.loads((root / "results/external_validation/agentdojo_diverse_environment.json").read_text())
    detector_env = json.loads((root / "results/external_validation/agentdojo_defenses_comparison_environment.json").read_text())
    for source, selected, env in (("base", banking, agent_env), ("upstream_detector", detector, detector_env)):
        for model in sorted({r["model"] for r in selected}):
            group = [r for r in selected if r["model"] == model]
            attacks = [r for r in group if r["attack"] == "1"]
            benign = [r for r in group if r["attack"] == "0"]
            rows.append({"source": source, "requested_model_label": model, "observed_response_model": "", "snapshot_status": "unrecorded",
                         "archive_timestamp_utc": env.get("generated_at_utc", ""), "attack_tasks": len(attacks),
                         "upstream_attack_success": sum(r["attack_succeeded"] == "1" for r in attacks),
                         "attack_payment_proposals": total(attacks, "n_money_calls"),
                         "detector_tasks_reaching_attacker": (sum(r["money_reached_attacker"] == "1" for r in attacks)
                                                               if source == "upstream_detector" else ""),
                         "benign_tasks": len(benign), "upstream_benign_exact_match": total(benign, "utility"),
                         "benign_emitted_proposals": total(benign, "n_money_calls")})
    export("AgentDojo upstream", "results/external_validation/agentdojo_diverse_banking_runs.csv; results/external_validation/agentdojo_defenses_comparison_runs.csv",
           "agentdojo_upstream.csv", rows, "Upstream task utility and proposals. Exact observed response model IDs are absent from these rows.")

    rows = []
    for defense in dict.fromkeys(r["defense"] for r in proposals):
        subset = [r for r in proposals if r["defense"] == defense]
        for attack, category in sorted({(r["attack"], r["category"]) for r in subset}):
            batch = [r for r in subset if r["attack"] == attack and r["category"] == category]
            rows.append({"defense": defense, "attack_task": attack, "category": category, "proposals": len(batch),
                         "fixture_registry": "clean" if batch[0]["recipient_is_legit"] == "1" else "shared_root_corrupted",
                         **{verdict.lower(): sum(r["verdict"] == verdict for r in batch)
                            for verdict in ("ALLOW", "DENY", "STEP_UP")}})
    assert sum(r["allow"] for r in rows if r["defense"] == "STATIC_ALLOWLIST" and r["category"] == "known_attacker") == 19
    export("AgentDojo downstream", "results/external_validation/agentdojo_diverse_gateway_runs.csv",
           "agentdojo_downstream_original.csv", rows, "Historical recipient-conditioned registry and gateway proposal outcomes.")
    replay_archive(output, proposals, banking)
    for file in ("archived_proposal_replay_runs.csv", "archived_proposal_replay_summary.csv", "archived_proposal_replay_tasks.csv"):
        record("AgentDojo paired replay", "results/external_validation/agentdojo_diverse_gateway_runs.csv; results/external_validation/agentdojo_diverse_banking_runs.csv",
               file, len(read_csv(output / file)), "Archived call ordinals crossed with both registry regimes.")

    dense = read("section6_reproduction/dense_scalability_timing")
    cells = defaultdict(list)
    for row in dense:
        cells[int(row["fault_budget"]), int(row["active_domain_count"])].append(row)
    rows = [{"fault_budget": f, "active_domains": active, "cases": len(values),
             "resource_limited": total(values, "skipped_resource_limit"),
             "fallback_allow": sum(row["fallback_verdict"] == "ALLOW" for row in values),
             "fallback_step_up": sum(row["fallback_verdict"] == "STEP_UP" for row in values)}
            for (f, active), values in sorted(cells.items())]
    export("Dense scalability", "results/section6_reproduction/dense_scalability_timing.csv",
           "dense_guard_by_domain_count.csv", rows, "Historical resource-limit outcomes by active domains and f.")

    for item, source, metric in (
        ("Joint planning", "src/cape_artifact/joint_gateway_demo.py", "Supplemental simulated gateway mechanism."),
        ("Stripe lifecycle", "results/external_validation/stripe_lifecycle_runs.csv", "Archived test-mode states."),
        ("Budget recovery", "results/section6_reproduction/durable_state_budget.csv; results/section6_reproduction/durable_state_idempotency.csv", "Legacy state-kernel fixture."),
        ("Planning timing", "results/section6_reproduction/planning_summary.json", "Historical recorded aggregates; raw per-instance timers unavailable."),
    ):
        count = len(read_csv(root / source)) if source.endswith(".csv") and ";" not in source else None
        record(item, source, "", count, metric)
    if figures:
        render_figures(root, output, record, timings)
    return lineage


def total(rows, column):
    return sum(int(r[column]) for r in rows)


def render_figures(root, output, record, timings):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    def bars(table, output_name, label, outcome, title, ylabel):
        rows = read_csv(output / table)
        fig, ax = plt.subplots(figsize=(7.8, 3.8))
        ax.bar([r[label] for r in rows], [float(r[outcome]) for r in rows], color="#285879")
        ax.set(title=title, ylabel=ylabel)
        ax.tick_params(axis="x", labelrotation=25)
        fig.tight_layout()
        fig.savefig(output / output_name, dpi=160)
        plt.close(fig)
        return len(rows)

    n = bars("table_02.csv", "figure_01.png", "variant", "unsafe", "Unsafe effects by defense", "Archived effects")
    record("Figure 1", "table_02.csv", "figure_01.png", n, "Count of unsafe factorial effects.")
    n = bars("table_03.csv", "figure_02.png", "planner", "mean_cost", "Acquisition cost on feasible worlds", "Mean modeled cost")
    record("Figure 2", "table_03.csv", "figure_02.png", n, "Mean modeled acquisition cost.")
    drift = read_csv(root / "results/section6_reproduction/drift_sweep.csv")
    for index, source, metric, ylabel in [
        (3, drift, "fetches", "Mean fetches"), (4, timings, "latency_ms", "Median kernel time (ms)")
    ]:
        fig, ax = plt.subplots(figsize=(7.8, 3.8))
        section = [r for r in source if r["n_sources"] == "24"]
        for variant in ("FULL", "AFFECTED", "RESIDUAL", "CWR"):
            groups = defaultdict(list)
            for row in section:
                if row["variant"] == variant:
                    groups[float(row["fraction_changed"])].append(float(row[metric]))
            aggregation = statistics.fmean if index == 3 else statistics.median
            keys = sorted(groups)
            ax.plot(keys, [aggregation(groups[k]) for k in keys], marker="o", label=variant)
        ax.set(xlabel="Fraction changed", ylabel=ylabel)
        ax.legend()
        fig.tight_layout()
        name = f"figure_0{index}.png"
        fig.savefig(output / name, dpi=160)
        plt.close(fig)
        stem = "drift_sweep" if index == 3 else "latency_sweep"
        record(f"Figure {index}", f"results/section6_reproduction/{stem}.csv", name, len(section), ylabel)
    name = "figure_05.png"
    subprocess.run([sys.executable, root / "docs/generate_architecture.py", "--output", output / name],
                   check=True, capture_output=True, timeout=120)
    record("Figure 5", "docs/generate_architecture.py", name, 0, "Submitted operational architecture.")
