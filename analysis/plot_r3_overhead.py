#!/usr/bin/env python3
"""Figure 3 (R3): per-connect latency under none / narrow / wide observation policy.

Reads results/r3_overhead.csv (written by run-overhead.sh), takes the selected
run (default: latest), and draws two small multiples, p50 and p99, in µs.
Bar = median across rounds; whisker = min..max across rounds; dots = each round.
Rounds in which at least one connect stalled for >200 ms (n_slow > 0; in practice a
~1 s SYN retransmit after a listen-queue overflow) are drawn as hollow rings and
counted per condition. The label above each policy bar is its median overhead vs. 'none'.
Rows with failed connects (n_err > 0) are reported and dropped.
Writes figures/r3_overhead.{pdf,png}.

Usage: python analysis/plot_r3_overhead.py [--csv PATH] [--run-id ID|all] [--out-dir DIR]
"""
import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

BAR = "#2a78d6"     # categorical slot 1 (single series)
DOT = "#0b0b0b"
STALL = "#d03b3b"   # status: critical (always paired with a ring marker + legend label)
INK = "#0b0b0b"
INK_2 = "#52514e"
GRID = "#e4e3df"
SURFACE = "#fcfcfb"

COND_ORDER = ["none", "narrow", "wide"]
COND_LABEL = {"none": "no policy", "narrow": "narrow\nsys_connect", "wide": "wide\ntcp_connect"}
METRICS = [("p50_ms", "p50"), ("p99_ms", "p99")]


def load(csv_path: Path, run_id: str | None) -> tuple[pd.DataFrame, str]:
    df = pd.read_csv(csv_path, dtype={"run_id": str})
    if run_id is None:
        run_id = sorted(df["run_id"].unique())[-1]
    if run_id != "all":
        df = df[df["run_id"] == run_id]
        if df.empty:
            raise SystemExit(f"{csv_path}: no rows for run_id {run_id}")
    # Older CSVs (v1) have no n_slow column: treat as unknown -> no stall marking.
    df = df.copy()
    df["stall"] = df["n_slow"].fillna(0).gt(0) if "n_slow" in df else False
    bad = df[df["n_err"] > 0]
    if not bad.empty:
        print(f"WARNING: dropping {len(bad)} row(s) with failed connects:\n{bad}")
        df = df[df["n_err"] == 0]
    return df, run_id


def summary(df: pd.DataFrame) -> pd.DataFrame:
    """Median / min / max across rounds, in µs, per condition and metric."""
    rows = []
    for c in COND_ORDER:
        sub = df[df["condition"] == c]
        for col, name in METRICS:
            v = sub[col] * 1000.0
            rows.append({"condition": c, "metric": name, "rounds": len(v),
                         "median_us": v.median(), "min_us": v.min(), "max_us": v.max()})
    return pd.DataFrame(rows)


def plot(df: pd.DataFrame, run_id: str, out_dir: Path) -> None:
    s = summary(df)
    print(s.to_string(index=False, float_format=lambda x: f"{x:.2f}"))

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.7), facecolor=SURFACE)
    x = np.arange(len(COND_ORDER))
    rng = np.random.default_rng(0)  # fixed jitter so the figure is reproducible

    for ax, (col, name) in zip(axes, METRICS):
        ax.set_facecolor(SURFACE)
        m = s[s["metric"] == name].set_index("condition").reindex(COND_ORDER)
        ax.bar(x, m["median_us"], width=0.55, color=BAR, zorder=2)
        ax.vlines(x, m["min_us"], m["max_us"], color=INK, linewidth=1.2, zorder=3)
        for xi, c in zip(x, COND_ORDER):
            sub = df[df["condition"] == c]
            v = sub[col].to_numpy() * 1000.0
            stall = sub["stall"].to_numpy()
            jit = xi + rng.uniform(-0.12, 0.12, len(v))
            ax.scatter(jit[~stall], v[~stall], s=14, color=DOT, edgecolor=SURFACE,
                       linewidth=0.8, zorder=4, label="round")
            ax.scatter(jit[stall], v[stall], s=30, facecolor="none", edgecolor=STALL,
                       linewidth=1.4, zorder=5, label="round with a ~1 s connect stall")
            ax.text(xi, -0.30, f"stalls {int(stall.sum())}/{len(stall)}", ha="center",
                    va="top", color=INK_2, fontsize=8, transform=ax.get_xaxis_transform())
        base = m.loc["none", "median_us"]
        top = m["max_us"].max()
        for xi, c in zip(x, COND_ORDER):
            if c == "none":
                txt = f"{m.loc[c, 'median_us']:.1f} µs"
            else:
                txt = f"{m.loc[c, 'median_us']:.1f} µs\n(+{m.loc[c, 'median_us'] - base:.1f})"
            ax.text(xi, m.loc[c, "max_us"] + 0.04 * top, txt, ha="center", va="bottom",
                    color=INK, fontsize=8.5)
        ax.set_ylim(0, top * 1.35)
        ax.set_xticks(x)
        ax.set_xticklabels([COND_LABEL[c] for c in COND_ORDER], color=INK, fontsize=9)
        ax.set_title(f"{name} per-connect latency", fontsize=10, color=INK, loc="left")
        ax.set_ylabel("µs", color=INK_2)
        ax.yaxis.grid(True, color=GRID, linewidth=0.8, zorder=0)
        ax.tick_params(colors=INK_2, length=0)
        for sp in ("top", "right", "left"):
            ax.spines[sp].set_visible(False)
        ax.spines["bottom"].set_color(INK_2)

    stalls = df.groupby("condition")["stall"].agg(["sum", "size"])
    print("rounds with a >200 ms connect stall:\n" + stalls.to_string())
    h, l = axes[0].get_legend_handles_labels()
    keep = {lab: hnd for hnd, lab in zip(h, l)}
    fig.legend(list(keep.values()), list(keep.keys()), loc="upper right",
               bbox_to_anchor=(0.98, 0.99), ncol=2, frameon=False, fontsize=8)
    n_rounds = int(s["rounds"].max())
    n_conn = int(df["n"].iloc[0])
    # Neutral title: the conclusion must come from the numbers, not be hard-coded.
    fig.suptitle("Cost of the observation hook per TCP connect",
                 x=0.02, ha="left", fontsize=11, color=INK)
    fig.text(0.02, 0.01,
             f"{n_conn} loopback connects per measurement, {n_rounds} interleaved rounds. "
             f"Bar = median, whisker = min–max, dots = rounds.\nrun {run_id}",
             ha="left", va="bottom", color=INK_2, fontsize=7.5)
    fig.subplots_adjust(left=0.08, right=0.98, top=0.80, bottom=0.30, wspace=0.28)
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(out_dir / f"r3_overhead.{ext}", dpi=200, facecolor=SURFACE)
    print(f"wrote {out_dir}/r3_overhead.{{pdf,png}}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", type=Path, default=ROOT / "results" / "r3_overhead.csv")
    ap.add_argument("--run-id", default=None, help="run_id to plot, or 'all' (default: latest)")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "figures")
    args = ap.parse_args()
    df, run_id = load(args.csv, args.run_id)
    plot(df, run_id, args.out_dir)


if __name__ == "__main__":
    main()
