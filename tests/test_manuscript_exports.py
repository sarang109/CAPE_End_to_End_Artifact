"""Protect the revised numbering and the macOS timing source in the exports."""
from hashlib import sha256
from pathlib import Path

from cape_artifact.reproduce_manuscript import read_csv, reproduce
from cape_artifact.manuscript_tables import MACOS_LATENCY, median_series


ROOT = Path(__file__).resolve().parents[1]
EXPORTS = ROOT / "revision_results/manuscript"


def test_reproduce_manuscript_tables(tmp_path):
    assert reproduce(ROOT, tmp_path, figures=False) == (29, 0)

    for table in EXPORTS.glob("table_*.csv"):
        if table.name != "table_figure_manifest.csv":
            assert (tmp_path / table.name).read_bytes() == table.read_bytes(), table.name


def test_figure_six_series_uses_macos_archive():
    record = next(row for row in read_csv(EXPORTS / "table_figure_manifest.csv") if row["item"] == "Figure 6")
    source = ROOT / "revision_results/2026-11-26-release-v1" / MACOS_LATENCY
    assert ROOT / record["source"] == source
    assert sha256((EXPORTS / record["output"]).read_bytes()).hexdigest() == record["sha256"]
    expected = median_series(read_csv(source), "latency_ms")
    series = read_csv(EXPORTS / "figure_06_series.csv")
    observed = [(r["variant"], int(r["changed_sources"]), float(r["median"]), int(r["samples"])) for r in series]
    assert observed == expected
