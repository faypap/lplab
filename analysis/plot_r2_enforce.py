#!/usr/bin/env python3
"""Figure 2 (R2): enforcement on sys_connect vs. the io_uring path.

Reads every results/r2_enforce_<policy>.csv written by run-enforce.sh (one per
enforcement policy), takes the latest run of each, and draws one panel per
policy. For each path, two rates over the repetitions:
  - process killed by the enforcement policy
  - TCP connect actually issued (witnessed by the tcp_connect hook, i.e. SYN left)
The verdict under each group is recomputed here from killed/witness, so older
CSVs with different outcome labels are read correctly.
Writes figures/r2_enforce.{pdf,png}.

Usage: python analysis/plot_r2_enforce.py [--results-dir DIR] [--out-dir DIR]
"""
import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SERIES_1 = "#2a78d6"   # categorical slot 1: process killed
SERIES_2 = "#eb6834"   # categorical slot 2: SYN left
INK = "#0b0b0b"
INK_2 = "#52514e"
GRID = "#e4e3df"
SURFACE = "#fcfcfb"

PATH_ORDER = ["connect_tcp", "io_uring_conn"]
PATH_LABEL = {"connect_tcp": "connect()", "io_uring_conn": "io_uring"}
# Panel order and titles; unknown policies are appended with their raw name.
POLICY_TITLE = {
    "enf-egress-syscall-connect": "Sigkill on sys_connect",
    "enf-egress-syscall-connect-override": "Override + Sigkill on sys_connect\n(as recommended by Tetragon docs)",
}


def classify(killed: bool, witness: bool) -> str:
    if not witness:
        return "BLOCKED"
    return "KILLED_AFTER_SEND" if killed else "ESCAPED"


def load(results_dir: Path) -> list[tuple[str, str, pd.DataFrame]]:
    files = sorted(results_dir.glob("r2_enforce_*.csv"))
    if not files:
        raise SystemExit(f"no r2_enforce_*.csv in {results_dir}")
    panels = []
    for f in files:
        policy = f.stem.removeprefix("r2_enforce_")
        raw = pd.read_csv(f, dtype={"run_id": str})
        need = {"run_id", "rep", "path", "killed", "witness_tcp_connect"}
        if need - set(raw.columns):
            raise SystemExit(f"{f}: missing columns {sorted(need - set(raw.columns))}")
        run_id = sorted(raw["run_id"].unique())[-1]
        raw = raw[raw["run_id"] == run_id].copy()
        raw["k"] = raw["killed"].eq("yes")
        raw["w"] = raw["witness_tcp_connect"].eq("yes")
        raw["verdict"] = [classify(k, w) for k, w in zip(raw["k"], raw["w"])]
        agg = raw.groupby("path").agg(
            n=("rep", "size"), killed=("k", "sum"), issued=("w", "sum"),
            verdicts=("verdict", lambda s: s.value_counts().to_dict()),
        ).reindex([p for p in PATH_ORDER if p in set(raw["path"])])
        panels.append((policy, run_id, agg))
    order = list(POLICY_TITLE)
    panels.sort(key=lambda t: order.index(t[0]) if t[0] in order else len(order))
    return panels


def verdict_text(verdicts: dict, n: int) -> str:
    label = {"BLOCKED": "blocked", "KILLED_AFTER_SEND": "killed after SYN sent",
             "ESCAPED": "ESCAPED"}
    if len(verdicts) == 1:
        (v, k), = verdicts.items()
        return f"{label[v]} {k}/{n}"
    return ", ".join(f"{label[v]} {k}" for v, k in verdicts.items()) + f" (of {n})"


def plot(panels, out_dir: Path) -> None:
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, axes = plt.subplots(1, len(panels), figsize=(3.6 * len(panels) + 0.6, 3.3),
                             facecolor=SURFACE, sharey=True, squeeze=False)
    w, gap = 0.34, 0.02
    for ax, (policy, run_id, agg) in zip(axes[0], panels):
        ax.set_facecolor(SURFACE)
        x = np.arange(len(agg))
        for col, label, colour, side in [
            ("killed", "process killed by policy", SERIES_1, -1),
            ("issued", "SYN sent (seen at tcp_connect)", SERIES_2, +1),
        ]:
            pct = 100 * agg[col] / agg["n"]
            xs = x + side * (w / 2 + gap)
            ax.bar(xs, pct, width=w, color=colour, label=label, zorder=2)
            for xi, p, k, n in zip(xs, pct, agg[col], agg["n"]):
                ax.text(xi, p + 2, f"{k}/{n}", ha="center", va="bottom", color=INK, fontsize=8.5)
        for xi, (path, r) in zip(x, agg.iterrows()):
            txt = verdict_text(r.verdicts, r.n)
            ax.text(xi, -0.22, txt, ha="center", va="top", color=INK, fontsize=8.5,
                    fontweight="bold" if "ESCAPED" in txt else "normal",
                    transform=ax.get_xaxis_transform(), clip_on=False)
        ax.set_xticks(x)
        ax.set_xticklabels([PATH_LABEL.get(p, p) for p in agg.index], color=INK)
        ax.set_ylim(0, 115)
        ax.set_yticks([0, 25, 50, 75, 100])
        ax.yaxis.grid(True, color=GRID, linewidth=0.8, zorder=0)
        ax.tick_params(colors=INK_2, length=0)
        for s in ("top", "right", "left"):
            ax.spines[s].set_visible(False)
        ax.spines["bottom"].set_color(INK_2)
        ax.set_title(POLICY_TITLE.get(policy, policy), fontsize=9.5, color=INK, pad=6)
        ax.text(0.5, -0.36, f"run {run_id}", ha="center", va="top", color=INK_2,
                fontsize=7, transform=ax.transAxes)
    axes[0][0].set_ylabel("% of repetitions", color=INK_2)

    fig.suptitle("Enforcement on sys_connect: what actually stops the connection?",
                 x=0.02, ha="left", fontsize=11, color=INK, y=0.995)
    handles, labels = axes[0][0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper left", bbox_to_anchor=(0.02, 0.94), ncol=2,
               frameon=False, fontsize=8.5, handlelength=1.2)
    fig.subplots_adjust(left=0.08, right=0.98, top=0.68, bottom=0.25, wspace=0.08)
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(out_dir / f"r2_enforce.{ext}", dpi=200, facecolor=SURFACE)
    print(f"wrote {out_dir}/r2_enforce.{{pdf,png}}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results-dir", type=Path, default=ROOT / "results")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "figures")
    args = ap.parse_args()
    plot(load(args.results_dir), args.out_dir)


if __name__ == "__main__":
    main()
