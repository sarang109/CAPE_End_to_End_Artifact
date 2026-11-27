"""Run the CAPE major-revision local studies into a new, versioned directory."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from functools import partial
from importlib import metadata
from pathlib import Path

from .revision_archive import export_archive, read_csv
from .revision_payees import held_out_study
from .revision_studies import (
    CHANGE_RATE_LEVELS, CHANGE_SEEDS, DFMR_SEEDS, REFRESH_PERIODS,
    ap2_study, dfmr_study, factorial_study, provenance_study, version_study, write_csv,
)
from .section6_reproduction.factorial_workload import SEEDS as FACTORIAL_SEEDS

BASE_COMMIT = "fd299495752153500db479c9715d1ce9c377dde1"
AP2_COMMIT = "e1ea56db72a6385bce3e5c1112b3a56ce60acb43"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _json(path: Path, data: dict) -> None:
    with path.open("x", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _verify_archive(root: Path) -> dict[str, str]:
    expected = {}
    for line in (root / "docs/submitted_results.sha256").read_text().splitlines():
        checksum, name = line.split("  ", 1)
        expected[name] = checksum
        if _digest(root / name) != checksum:
            raise ValueError(f"submitted artifact differs from recorded SHA-256: {name}")
    return expected


def _git_head(root: Path) -> str | None:
    command = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=False,
                             text=True, capture_output=True)
    return command.stdout.strip() if command.returncode == 0 else None


def _lineage(output: Path, entry, files, source, metrics):
    return [{"item": name.removesuffix(".csv").replace("_", " "), "entry_point": entry,
             "source": source, "output": name, "row_count": len(read_csv(output / name)),
             "metric": metrics} for name in files]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--no-figures", action="store_true")
    parser.add_argument("--agentdojo-wheel", type=Path)
    parser.add_argument("--opa", type=Path)
    args = parser.parse_args()
    if bool(args.opa) != bool(args.agentdojo_wheel):
        parser.error("--opa and --agentdojo-wheel are used together")
    output = args.output_dir.resolve()
    if output.is_relative_to(REPO_ROOT / "results"):
        parser.error("choose a new directory outside the submitted results tree")
    expected = _verify_archive(REPO_ROOT)
    output.mkdir(parents=True, exist_ok=False)
    start = datetime.now(timezone.utc)
    environment = {
        "run_id": output.name, "started_utc": start.isoformat(), "submitted_commit": BASE_COMMIT,
        "working_tree_base_commit": _git_head(REPO_ROOT), "ap2_sdk_commit": AP2_COMMIT,
        "python": sys.version, "os": platform.platform(), "architecture": platform.machine(),
        "processors": platform.processor(), "pilot": args.pilot,
        "figures": not args.no_figures, "external_reference_scoring": args.opa is not None,
        "hosted_provider_calls": 0, "real_processor_calls": 0, "label_schema_version": 1,
        "ap2_repetitions": 1 if args.pilot else 20,
        "seeds": {"dfmr_and_provenance": DFMR_SEEDS, "longitudinal": CHANGE_SEEDS, "factorial": FACTORIAL_SEEDS},
        "periodic_refresh_intervals": REFRESH_PERIODS, "target_silent_percentages": CHANGE_RATE_LEVELS,
        "distribution_versions": {d.metadata["Name"]: d.version for d in metadata.distributions()},
        "timing": {
            "planning_ns": "perf_counter_ns inside planner, excludes evidence HTTP and SQLite execution",
            "dfmr_small_planning_ns": "excludes off-path comparator-tree enumeration",
            "loopback_elapsed_ms": "whole local gateway request, excluding mandate issuance and common cache priming",
            "allocator_peak_bytes": "separate tracemalloc acquisition run; Python allocator allocations only",
            "opa": "batched eval, separate CLI wall and internal metrics",
        },
    }
    source_paths = [*sorted((REPO_ROOT / "src/cape_artifact").rglob("*.py")),
                    *sorted((REPO_ROOT / "src/cape_artifact/revision_policy").glob("*.rego")),
                    *sorted((REPO_ROOT / "tests").glob("*.py")),
                    REPO_ROOT / "pyproject.toml", REPO_ROOT / "docs/generate_architecture.py"]
    environment["source_sha256"] = {str(p.relative_to(REPO_ROOT)): _digest(p) for p in source_paths}
    _json(output / "environment.json", environment)

    print("Exporting submitted table lineage", flush=True)
    lineage = export_archive(REPO_ROOT, output, figures=not args.no_figures)
    suites = (
        (factorial_study, ("factorial_runs.csv", "factorial_summary.csv"),
         "factorial_workload.resolve_world", "Matched positive witness policies; attempted and usable reads, modeled cost and completion."),
        (partial(ap2_study, state_limits_only=True), ("ap2_runs.csv", "ap2_summary.csv", "ap2_paired.csv"),
         "scenarios.scenario_catalog; RevisionGateway", "Paired local effects, attempted/usable reads, commit reason and loopback latency."),
        (partial(dfmr_study, state_limits_only=True), ("dfmr_runs.csv", "dfmr_summary.csv"),
         "revision_studies.declare_layout; dfmr.acquire", "Measured acquisition cost, verdict, modeled worst path, guard/fallback and allocator peak."),
        (provenance_study, ("provenance_runs.csv", "provenance_summary.csv"),
         "revision_studies.declare_layout; dfmr.acquire", "Certification and completion under paired true and declared graphs."),
        (partial(version_study, state_limits_only=True), ("version_runs.csv", "version_events.csv", "version_summary.csv"),
         "revision_studies.version_study; RevisionGateway", "Silent and faithful events, stale attestations, detection delay and refresh costs."),
    )
    for suite, filenames, source, metrics in suites:
        name = (suite.func if isinstance(suite, partial) else suite).__name__
        print(f"Running {name}", flush=True)
        suite(output, pilot=args.pilot)
        lineage.extend(_lineage(output, f"revision_studies.{name}", filenames, source, metrics))
    if args.opa:
        print("Scoring pinned payee references", flush=True)
        held_out_study(output, args.agentdojo_wheel, args.opa.resolve())
        lineage.extend(_lineage(output, "revision_payees.held_out_study",
                                ("held_out_payee_runs.csv", "held_out_payee_tasks.csv", "held_out_payee_summary.csv"),
                                "AgentDojo 0.1.35 v1.2.2 task references; held_out_reference.json",
                                "Known, new, policy-ineligible and unknown calls; task payment-call exact match."))
    write_csv(output / "table_figure_manifest.csv", lineage)
    if _verify_archive(REPO_ROOT) != expected:
        raise ValueError("submitted artifact manifest changed during the run")
    _json(output / "run_manifest.json", {
        "run_id": output.name, "finished_utc": datetime.now(timezone.utc).isoformat(),
        "submitted_results_verified": len(expected),
        "output_sha256": {p.name: _digest(p) for p in sorted(output.iterdir())},
    })
    print(output, flush=True)


if __name__ == "__main__":
    main()
