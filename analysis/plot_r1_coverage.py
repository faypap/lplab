#!/usr/bin/env python3
"""Figure 1 (R1): egress coverage matrix, path x hook point.

Reads the raw per-repetition rows that run-matrix.sh appends to
results/r1_matrix.csv (run_id,rep,path,hook,outcome), aggregates the selected
run over its repetitions, and writes figures/r1_coverage.{pdf,png}.
Every number in the figure comes from that CSV.

Usage: python analysis/plot_r1_coverage.py [--csv PATH] [--run-id ID|all] [--out-dir DIR]
       (default: the most recent run_id in the CSV)
"""
import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import FancyBboxPatch, Patch

ROOT = Path(__file__).resolve().parents[1]

# Status colours (fixed palette); text never wears these, only the cell fill does.
GOOD = "#0ca30c"
WARNING = "#fab219"  # mixed outcome across repetitions (should not happen)
CRITICAL = "#d03b3b"
INK = "#0b0b0b"
INK_2 = "#52514e"
SURFACE = "#fcfcfb"

PATH_ORDER = ["connect_tcp", "io_uring_conn", "sendto_udp", "raw_socket"]
HOOK_ORDER = ["sys_connect", "tcp_connect"]
HOOK_LABEL = {
    "sys_connect": "sys_connect\n(syscall, narrow)",
    "tcp_connect": "tcp_connect\n(kernel fn, wide)",
}
HEADLINE_PATH = "io_uring_conn"  # the blind-spot row
MECHANISM = {
    "connect_tcp": "connect()",
    "io_uring_conn": "io_uring",
    "sendto_udp": "sendto() UDP",
    "raw_socket": "raw IP (Scapy)",
}


def load(csv_path: Path, run_id: str | None) -> tuple[pd.DataFrame, str]:
    raw = pd.read_csv(csv_path, comment="#", dtype={"run_id": str})
    expected = {"run_id", "rep", "path", "hook", "outcome"}
    missing = expected - set(raw.columns)
    if missing:
        raise SystemExit(f"{csv_path}: missing columns {sorted(missing)}")
    bad = set(raw["outcome"]) - {"seen", "missed"}
    if bad:
        raise SystemExit(f"{csv_path}: unknown outcome values {sorted(bad)}")
    if run_id is None:
        run_id = sorted(raw["run_id"].unique())[-1]
    if run_id != "all":
        raw = raw[raw["run_id"] == run_id]
        if raw.empty:
            raise SystemExit(f"{csv_path}: no rows for run_id {run_id}")
    # One row per (path, hook): how many repetitions saw it, out of how many.
    agg = (raw.assign(seen=raw["outcome"].eq("seen"))
              .groupby(["path", "hook"])["seen"]
              .agg(n_seen="sum", n="size").reset_index())
    agg["outcome"] = agg.apply(
        lambda r: "seen" if r.n_seen == r.n else ("missed" if r.n_seen == 0 else "mixed"),
        axis=1)
    agg["mechanism"] = agg["path"].map(MECHANISM).fillna("")
    return agg, run_id


def plot(df: pd.DataFrame, run_id: str, out_dir: Path) -> None:
    paths = [p for p in PATH_ORDER if p in set(df["path"])]
    hooks = [h for h in HOOK_ORDER if h in set(df["hook"])]
    mech = df.drop_duplicates("path").set_index("path")["mechanism"]
    cell = df.set_index(["path", "hook"])

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, ax = plt.subplots(figsize=(6.2, 3.6), facecolor=SURFACE)
    ax.set_facecolor(SURFACE)

    gap = 0.06  # surface gap between cells
    for i, path in enumerate(paths):
        y = len(paths) - 1 - i
        for j, hook in enumerate(hooks):
            row = cell.loc[(path, hook)]
            outcome = row["outcome"]
            seen = outcome == "seen"
            colour = {"seen": GOOD, "missed": CRITICAL, "mixed": WARNING}[outcome]
            ax.add_patch(FancyBboxPatch(
                (j + gap, y + gap), 1 - 2 * gap, 1 - 2 * gap,
                boxstyle="round,pad=0,rounding_size=0.06",
                facecolor=colour, alpha=0.18 if seen else 0.22,
                edgecolor=colour, linewidth=1.2,
                hatch={"seen": None, "missed": "////", "mixed": ".."}[outcome],  # texture for greyscale/print
            ))
            label = {"seen": "\u2713 seen", "missed": "\u2717 MISSED",
                     "mixed": "~ mixed"}[outcome]
            ax.text(j + 0.5, y + 0.56, label, ha="center", va="center",
                    color=INK, fontsize=11,
                    fontweight="bold" if (path == HEADLINE_PATH and not seen) else "normal")
            ax.text(j + 0.5, y + 0.28, f"seen in {int(row['n_seen'])}/{int(row['n'])} reps",
                    ha="center", va="center", color=INK_2, fontsize=8)

    ax.set_xlim(0, len(hooks))
    ax.set_ylim(0, len(paths))
    ax.set_xticks([j + 0.5 for j in range(len(hooks))])
    ax.set_xticklabels([HOOK_LABEL.get(h, h) for h in hooks], color=INK)
    ax.xaxis.tick_top()
    ax.set_yticks([len(paths) - 1 - i + 0.5 for i in range(len(paths))])
    ax.set_yticklabels(
        [f"{p}\n{mech[p]}" for p in paths], color=INK)
    for tick in ax.get_yticklabels():
        if tick.get_text().startswith(HEADLINE_PATH):
            tick.set_fontweight("bold")
    ax.tick_params(length=0, pad=6)
    for s in ax.spines.values():
        s.set_visible(False)

    # Coverage summary per hook point, computed from the data.
    cov = df.groupby("hook")["outcome"].apply(lambda s: (s == "seen").sum())
    n = df.groupby("hook").size()
    summary = "   ".join(f"{h}: {cov[h]}/{n[h]} paths seen" for h in hooks)
    if df["outcome"].eq("mixed").any():
        summary += "   (~ = not consistent across reps)"
    ax.set_xlabel(f"{summary}\nrun {run_id}", color=INK_2, fontsize=9, labelpad=8)

    fig.suptitle("Egress to non-allowlisted destination: coverage by hook point",
                 x=0.02, ha="left", fontsize=11, color=INK, y=0.995)
    handles = [
        Patch(facecolor=GOOD, alpha=0.18, edgecolor=GOOD, label="\u2713 seen"),
        Patch(facecolor=CRITICAL, alpha=0.22, edgecolor=CRITICAL, hatch="////",
              label="\u2717 missed"),
    ]
    if df["outcome"].eq("mixed").any():
        handles.append(Patch(facecolor=WARNING, alpha=0.22, edgecolor=WARNING,
                             hatch="..", label="~ mixed"))
    ax.legend(handles=handles, loc="upper left", bbox_to_anchor=(1.01, 1.0),
              frameon=False, fontsize=9)

    fig.tight_layout()
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(out_dir / f"r1_coverage.{ext}", dpi=200, facecolor=SURFACE)
    print(f"wrote {out_dir}/r1_coverage.{{pdf,png}}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", type=Path, default=ROOT / "results" / "r1_matrix.csv")
    ap.add_argument("--run-id", default=None,
                    help="run_id to plot, or 'all' to pool every run (default: latest)")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "figures")
    args = ap.parse_args()
    df, run_id = load(args.csv, args.run_id)
    plot(df, run_id, args.out_dir)


if __name__ == "__main__":
    main()
