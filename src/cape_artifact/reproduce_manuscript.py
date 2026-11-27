"""Reproduce revised manuscript tables and figures offline from archived runs."""
import argparse
import csv
from hashlib import sha256
from pathlib import Path
import subprocess

from . import manuscript_tables as tables

ARCHIVES = {
    "release": "revision_results/2026-11-26-release-v1",
    "dfmr": "revision_results/2026-11-26-dfmr-comparison-v2",
    "payee": "revision_results/2026-11-26-external-payee-v2",
}
ENTRY = "python -m cape_artifact.reproduce_manuscript"


def read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def reproduce(root, output, *, figures=True):
    destination = output.resolve()
    results_dir = (root / "revision_results").resolve()
    run_archives = (*results_dir.glob("2026-*"), (root / "results").resolve())
    if destination in {root.resolve(), results_dir} or any(
        archive == destination or archive in destination.parents for archive in run_archives
    ):
        raise ValueError("Choose a dedicated output directory outside the frozen run archives.")
    output.mkdir(parents=True, exist_ok=True)
    lineage = []
    tables_written = {}

    def relative_source(source, archive="release"):
        if source.startswith(("docs/", "src/")):
            return source
        if ":" in source:
            archive, source = source.split(":", 1)
        return f"{ARCHIVES[archive]}/{source}"

    def read(source, *, archive="release"):
        return read_csv(root / relative_source(source, archive))

    def record(item, path, rows, *sources, notes=""):
        lineage.append((item, ENTRY if path else "", " | ".join(relative_source(s) for s in sources),
                        path, rows, sha256((output / path).read_bytes()).hexdigest() if path else "", notes))

    def emit(table, header, source_rows, *sources):
        rows = list(source_rows)
        number = table.zfill(2) if table.isdigit() else table.lower()
        name = f"table_{number}.csv"
        write_csv(output / name, header, rows)
        record(f"Table {table}", name, len(rows), *sources)
        tables_written[table] = rows

    for i, note in enumerate((
        "Editorial contribution comparison. See manuscript Section 2.",
        "Design state and failure summary. See manuscript Section 3.3 and Figure 1.",
        "Illustrative witness repair example. See manuscript Section 4.2.",
    ), 1):
        record(f"Table {i}", "", 0, notes=note)
    for export in (tables.factorial_tables, tables.dfmr_tables, tables.ap2_tables,
                   tables.refresh_tables, tables.payee_tables, tables.dense_tables):
        export(read, emit)

    if figures:
        render_figures(root, output, read, record, tables_written)
    lineage.sort(key=lambda row: item_order(row[0]))
    write_csv(output / "table_figure_manifest.csv",
              ("item", "entry_point", "source", "output", "row_count", "sha256", "notes"), lineage)
    return len(tables_written), sum(row[0].startswith("Figure ") for row in lineage)


def item_order(item):
    family, n = item.split()
    if n[0].isdigit():
        return family == "Figure", "", int(n.rstrip("abc")), n[-1] if n[-1].isalpha() else ""
    return family == "Figure", n[0], int(n[1:]), ""


def render_figures(root, output, read, record, exports):
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib import pyplot as plt

    for n, source in ((1, "docs/authorization_lifecycle.dot"), (2, "docs/commit_boundary_architecture.dot")):
        name = f"figure_{n:02}.png"
        subprocess.run(["dot", "-Tpng", str(root / source), "-o", str(output / name)], check=True)
        extra = "src/cape_artifact/local_commit.py" if n == 1 else "src/cape_artifact/revision_gateway.py"
        record(f"Figure {n}", name, 0, source, extra, notes="Diagram generated from its DOT source.")

    style = {"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
             "axes.spines.right": False, "axes.labelcolor": "#242424"}
    with plt.rc_context(style):
        for n, table, source, ylabel, annotation in (
            (3, "4", "local/table_02.csv", "Unsafe authorizations", "{:.0f}"),
            (4, "6", "local/table_03.csv", "Mean modeled acquisition cost", "{:.2f}"),
        ):
            rows = exports[table]
            bar_values = [float(r[1]) for r in rows]
            fig, ax = plt.subplots(figsize=(6.3, 2.55))
            bars = ax.bar([r[0] for r in rows], bar_values, width=.64, color="#3b668c")
            ax.bar_label(bars, [annotation.format(x) for x in bar_values], padding=3, fontsize=8)
            ax.set(ylim=(0, max(bar_values)*1.16), ylabel=ylabel)
            ax.tick_params(axis="x", labelsize=8)
            ax.grid(axis="y", alpha=.18)
            ax.set_axisbelow(True)
            fig.tight_layout(pad=.7)
            name = f"figure_{n:02}.png"
            fig.savefig(output / name, dpi=235)
            plt.close(fig)
            record(f"Figure {n}", name, len(rows), source,
                   notes=f"Uses the values plotted from revised Table {table}.")

        variants = ("FULL", "AFFECTED", "RESIDUAL", "CWR")
        colors = ("#295989", "#da8628", "#497765", "#984748")
        markers = ("o", "s", "^", "D")
        for n, source, metric, ylabel in (
            (5, tables.MACOS_DRIFT, "fetches", "Median evidence fetches"),
            (6, tables.MACOS_LATENCY, "latency_ms", "Median kernel time (ms)"),
        ):
            series = tables.median_series(read(source), metric)
            csv_name = f"figure_{n:02}_series.csv"
            write_csv(output / csv_name, ("variant", "changed_sources", "median", "samples"), series)
            fig, ax = plt.subplots(figsize=(6.3, 2.8))
            for m, color, marker in zip(variants, colors, markers, strict=True):
                points = [(changed, value) for method, changed, value, _ in series if method == m]
                x, y = zip(*points, strict=True)
                dashed = n == 5 and m == "CWR"
                ax.plot(x, y, label=tables.FACTORS[m], color=color, marker=marker, linewidth=1.6,
                        markersize=4, linestyle="--" if dashed else "-", markerfacecolor="white" if dashed else color)
            ax.set(xlabel="Sources with changed versions", ylabel=ylabel, xticks=x)
            if n == 5:
                ax.legend(loc="lower center", bbox_to_anchor=(.5, 1.01), ncol=4, frameon=False)
            else:
                ax.legend(loc="upper left", ncol=2, frameon=False)
            ax.grid(axis="y", alpha=.2)
            fig.tight_layout(pad=.65)
            name = f"figure_{n:02}.png"
            fig.savefig(output / name, dpi=235)
            plt.close(fig)
            record(f"Figure {n}", name, sum(r[-1] for r in series), source,
                   notes=f"24 sources. Plotted medians and sample counts are in {csv_name}. Source is the macOS arm64 release rerun.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2],
                        help="Artifact checkout containing revision_results/")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--tables-only", action="store_true", help="Skip Matplotlib and Graphviz figures")
    args = parser.parse_args()
    table_count, figure_count = reproduce(args.root, args.output_dir, figures=not args.tables_only)
    print(f"Exported {table_count} result tables and {figure_count} figures to {args.output_dir}")


if __name__ == "__main__":
    main()
