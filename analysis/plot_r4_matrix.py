#!/usr/bin/env python3
"""Figure 4 (R2 + R4): hook point x enforcement action -> verdict, per egress path.

One row per enforcement policy (R2: results/r2_enforce_*.csv, R4:
results/r4_enforce_*.csv; latest run of each), one column per path (connect(),
io_uring). Each cell shows the verdict over the repetitions, recomputed from the
killed / witness columns exactly as in plot_r2_enforce.py:
  BLOCKED            no tcp_connect seen by the witness (no SYN left)
  KILLED_AFTER_SEND  process killed, but the SYN had already left
  ESCAPED            not killed, SYN left
Verdicts use the status palette and always carry a symbol + word, never colour
alone. A row whose policy the agents rejected (policy_state.txt says load_error)
is annotated, because `kubectl apply` reports success for it.
Writes figures/r4_enforcement_matrix.{pdf,png}.

Usage: python analysis/plot_r4_matrix.py [--results-dir DIR] [--out-dir DIR]
"""
import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parents[1]

INK, INK_2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
# status palette (good / warning / critical); label ink per fill for contrast
STATUS = {
    "BLOCKED":           ("#0aac23", "#ffffff", "✓ blocked"),
    "KILLED_AFTER_SEND": ("#fbb315", "#0b0b0b", "! killed after SYN"),
    "ESCAPED":           ("#dc3c3d", "#ffffff", "✗ escaped"),
}
PATHS = [("connect_tcp", "connect()"), ("io_uring_conn", "io_uring")]
# (experiment, policy) -> (hook, action, note); this order is the row order
ROWS = [
    ("r2", "enf-egress-syscall-connect",          "sys_connect",             "Sigkill", ""),
    ("r2", "enf-egress-syscall-connect-override", "sys_connect",             "Override + Sigkill", "Tetragon docs' recommendation"),
    ("r4", "enf-egress-tcp-connect-sigkill",      "tcp_connect",             "Sigkill", ""),
    ("r4", "enf-egress-tcp-connect-override",     "tcp_connect",             "Override", ""),
    ("r4", "enf-egress-secsock-override",         "security_socket_connect", "Override", "fmod_ret, no kernel change"),
]


def classify(killed: bool, witness: bool) -> str:
    if not witness:
        return "BLOCKED"
    return "KILLED_AFTER_SEND" if killed else "ESCAPED"


def load_row(results_dir: Path, exp: str, policy: str):
    f = results_dir / f"{exp}_enforce_{policy}.csv"
    if not f.exists():
        return None
    raw = pd.read_csv(f, dtype={"run_id": str})
    if raw.empty:
        return None
    run_id = sorted(raw["run_id"].unique())[-1]
    raw = raw[raw["run_id"] == run_id]
    cells = {}
    for path, _ in PATHS:
        r = raw[raw["path"] == path]
        v = [classify(k == "yes", w == "yes") for k, w in zip(r["killed"], r["witness_tcp_connect"])]
        cells[path] = (pd.Series(v).value_counts().to_dict(), len(v))
    state = results_dir / f"{exp}_events" / policy / run_id / "policy_state.txt"
    load_error = state.exists() and "load_error" in state.read_text()
    return run_id, cells, load_error


def plot(results_dir: Path, out_dir: Path) -> None:
    rows = []
    for exp, policy, hook, action, note in ROWS:
        got = load_row(results_dir, exp, policy)
        if got is None:
            print(f"skip {exp}/{policy}: no data")
            continue
        rows.append((exp, hook, action, note, *got))
    if not rows:
        raise SystemExit(f"no enforcement CSVs in {results_dir}")

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    n = len(rows)
    fig = plt.figure(figsize=(8.4, 0.62 * n + 1.5), facecolor=SURFACE)
    ax = fig.add_axes([0.0, 0.0, 1.0, 1.0])
    ax.set_xlim(0, 8.4); ax.set_ylim(0, 0.62 * n + 1.5); ax.axis("off")
    top = 0.62 * n + 1.5
    x_label, x_cells, cw, rh = 0.25, [4.0, 6.1], 2.05, 0.62

    ax.text(x_label, top - 0.30, "Where you hook decides whether io_uring is stopped",
            fontsize=11, color=INK, va="top")
    ax.text(x_label, top - 0.62, "egress to a non-allowlisted address, 10 repetitions per cell",
            fontsize=8.5, color=INK_2, va="top")
    y0 = top - 1.12
    ax.text(x_label, y0, "hook point · action", fontsize=8.5, color=INK_2, va="center")
    for xc, (_, lab) in zip(x_cells, PATHS):
        ax.text(xc + cw / 2, y0, lab, fontsize=9.5, color=INK, ha="center", va="center")

    prev_hook = None
    for i, (exp, hook, action, note, run_id, cells, load_error) in enumerate(rows):
        yc = y0 - 0.5 - i * rh
        if prev_hook is not None and hook != prev_hook:
            ax.plot([x_label, x_cells[1] + cw], [yc + rh / 2, yc + rh / 2], color=GRID, lw=0.8)
        prev_hook = hook
        ax.text(x_label, yc + 0.08, f"{hook} · {action}", fontsize=9, color=INK,
                va="center")
        sub = [exp.upper()]
        if load_error:
            sub.append("policy rejected at load (kubectl apply succeeded)")
        elif note:
            sub.append(note)
        ax.text(x_label, yc - 0.17, "  ·  ".join(sub), fontsize=7.2, color=INK_2, va="center")
        for xc, (path, _) in zip(x_cells, PATHS):
            counts, total = cells[path]
            verdict = max(counts, key=counts.get)
            fill, ink, word = STATUS[verdict]
            ax.add_patch(FancyBboxPatch((xc + 0.03, yc - rh / 2 + 0.06), cw - 0.06, rh - 0.12,
                                        boxstyle="round,pad=0,rounding_size=0.05",
                                        facecolor=fill, edgecolor=SURFACE, lw=2))
            label = f"{word}  {counts[verdict]}/{total}"
            if len(counts) > 1:
                label += "  (mixed)"
            ax.text(xc + cw / 2, yc, label, fontsize=8.6, color=ink, ha="center", va="center",
                    fontweight="bold")
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(out_dir / f"r4_enforcement_matrix.{ext}", dpi=200, facecolor=SURFACE)
    print(f"wrote {out_dir}/r4_enforcement_matrix.{{pdf,png}}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results-dir", type=Path, default=ROOT / "results")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "figures")
    args = ap.parse_args()
    plot(args.results_dir, args.out_dir)


if __name__ == "__main__":
    main()
