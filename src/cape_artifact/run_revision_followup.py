"""Run the local follow-up studies after the method and fixture changes."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from .revision_followup import (
    STUDY_LIMITS, dfmr_followup, payee_fault_followup, refresh_followup,
    source_merge_followup, write_registry_author_inputs,
)
from .run_revision import REPO_ROOT, _digest, _git_head, _json, _verify_archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    outputs = parser.add_mutually_exclusive_group(required=True)
    outputs.add_argument("--output-dir", type=Path)
    outputs.add_argument("--prepare-registry-inputs", type=Path)
    parser.add_argument("--agentdojo-wheel", type=Path)
    parser.add_argument("--independent-registry", type=Path)
    parser.add_argument("--prior-planning-run", type=Path,
                        default=REPO_ROOT / "revision_results/2026-11-26-planning-c-v1")
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--planning-only", action="store_true")
    args = parser.parse_args()
    if args.planning_only and (args.prepare_registry_inputs or args.independent_registry):
        parser.error("--planning-only is for the DFMR benchmark")
    if not args.planning_only and args.agentdojo_wheel is None:
        parser.error("--agentdojo-wheel is required for the registry benchmark")
    if args.prepare_registry_inputs is not None:
        write_registry_author_inputs(args.prepare_registry_inputs, args.agentdojo_wheel)
        return
    out = args.output_dir.resolve()
    if out.is_relative_to(REPO_ROOT / "results"):
        parser.error("choose a new directory outside the submitted results tree")
    archive = _verify_archive(REPO_ROOT)
    out.mkdir(parents=True, exist_ok=False)
    start = datetime.now(timezone.utc)
    dfmr_followup(out, args.prior_planning_run, pilot=args.pilot)
    if not args.planning_only:
        source_merge_followup(out, pilot=args.pilot)
        refresh_followup(out, pilot=args.pilot)
        payee_fault_followup(out, args.agentdojo_wheel, args.independent_registry)
    if _verify_archive(REPO_ROOT) != archive:
        raise RuntimeError("submitted archive changed")
    _json(out / "run_manifest.json", {
        "run_id": out.name, "started_utc": start.isoformat(), "finished_utc": datetime.now(timezone.utc).isoformat(),
        "working_tree_base_commit": _git_head(REPO_ROOT), "pilot": args.pilot,
        "suite": "planning_only" if args.planning_only else "all",
        "limits_for_10_source_dfmr": vars(STUDY_LIMITS), "elapsed_acceptance_ceiling_seconds": 5,
        "tie_break_scope": "Added after examining earlier cases. Existing and fresh seeds reported separately.",
        "refresh_scope": "Paired deterministic traces. Bootstrap resamples whole seed trajectories.",
        "source_sha256": {str(p.relative_to(REPO_ROOT)): _digest(p)
                          for p in sorted((REPO_ROOT / "src/cape_artifact").rglob("*.py"))},
        "output_sha256": {p.name: _digest(p) for p in sorted(out.iterdir())},
        "input_sha256": {"prior_planning_graph_rows": _digest(args.prior_planning_run / "dfmr_runs.csv"),
                         **({"agentdojo_wheel": _digest(args.agentdojo_wheel)}
                            if not args.planning_only else {}),
                         **({"independently_supplied_registry": _digest(args.independent_registry)}
                            if args.independent_registry is not None else {})},
    })
    print(out, flush=True)


if __name__ == "__main__":
    main()
