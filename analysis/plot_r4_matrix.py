#!/usr/bin/env python3
"""Figure 4 (R2 + R4 + R5): hook point x enforcement action -> verdict, per egress path.

One row per enforcement policy. The connect() and io_uring inline columns come from
the policy's own experiment (R2: results/r2_enforce_*.csv, R4: results/r4_enforce_*.csv);
the io_uring async and sqpoll columns come from R5 (results/r5_enforce_*.csv). The
latest run of each CSV is used. Each cell shows the verdict over the repetitions,
recomputed from the killed / witness columns exactly as in plot_r2_enforce.py:
  BLOCKED            no tcp_connect seen by the witness (no SYN left)
  KILLED_AFTER_SEND  process killed, but the SYN had already left
  ESCAPED            not killed, SYN left
Verdicts use the status palette and always carry a symbol + word, never colour
alone. A row whose policy the agents rejected (policy_state.txt says load_error)
is annotated, because `kubectl apply` reports success for it. Cells with no data
are drawn as "not run".
The script also checks that the R5 in-run controls (connect(), inline) give the
same verdicts as the original R2/R4 runs and prints the result.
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
NOT_RUN_FILL = "#efeeea"
# status palette (good / warning / critical); label ink per fill for contrast
STATUS = {
    "BLOCKED":           ("#0aac23", "#ffffff", "✓ blocked"),
    "KILLED_AFTER_SEND": ("#fbb315", "#0b0b0b", "! killed after SYN"),
    "ESCAPED":           ("#dc3c3d", "#ffffff", "✗ escaped"),
}
# (path in CSV, column label, source experiment; None = the row's own experiment)
PATHS = [
    ("connect_tcp",     "connect()",                      None),
    ("io_uring_conn",   "io_uring inline",                None),
    ("io_uring_async",  "io_uring async\n(iou-wrk worker)", "r5"),
    ("io_uring_sqpoll", "io_uring sqpoll\n(iou-sqp poller)", "r5"),
]
CONTROL_PATHS = ["connect_tcp", "io_uring_conn"]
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


def load_run(results_dir: Path, exp: str, policy: str):
    """Latest run of one enforcement CSV -> (run_id, rows of that run, load_error) or None."""
    f = results_dir / f"{exp}_enforce_{policy}.csv"
    if not f.exists():
        return None
    raw = pd.read_csv(f, dtype={"run_id": str})
    if raw.empty:
        return None
    run_id = sorted(raw["run_id"].unique())[-1]
    raw = raw[raw["run_id"] == run_id]
    state = results_dir / f"{exp}_events" / policy / run_id / "policy_state.txt"
    load_error = state.exists() and "load_error" in state.read_text()
    return run_id, raw, load_error


def cell(df, path: str):
    """Verdict counts for one path -> ({verdict: n}, total) or None if the path was not run."""
    if df is None:
        return None
    r = df[df["path"] == path]
    if r.empty:
        return None
    v = [classify(k == "yes", w == "yes") for k, w in zip(r["killed"], r["witness_tcp_connect"])]
    return pd.Series(v).value_counts().to_dict(), len(v)


def main_verdict(c):
    counts, _ = c
    return max(counts, key=counts.get)


def plot(results_dir: Path, out_dir: Path) -> None:
    rows = []
    for exp, policy, hook, action, note in ROWS:
        own = load_run(results_dir, exp, policy)
        if own is None:
            print(f"skip {exp}/{policy}: no data")
            continue
        r5 = load_run(results_dir, "r5", policy)
        frames = {None: own[1], "r5": r5[1] if r5 else None}
        cells = {path: cell(frames[src], path) for path, _, src in PATHS}
        # R5 in-run controls must reproduce the original experiment
        if r5 is not None:
            for path in CONTROL_PATHS:
                a, b = cell(own[1], path), cell(r5[1], path)
                if a and b:
                    same = main_verdict(a) == main_verdict(b) and len(a[0]) == len(b[0]) == 1
                    print(f"control {policy:38s} {path:14s} {exp.upper()}={main_verdict(a):18s} "
                          f"R5={main_verdict(b):18s} {'match' if same else 'MISMATCH'}")
        rows.append((exp, hook, action, note, own[2], r5 is not None, cells))
    if not rows:
        raise SystemExit(f"no enforcement CSVs in {results_dir}")

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    n = len(rows)
    width, rh = 10.6, 0.66
    height = rh * n + 1.75
    fig = plt.figure(figsize=(width, height), facecolor=SURFACE)
    ax = fig.add_axes([0.0, 0.0, 1.0, 1.0])
    ax.set_xlim(0, width); ax.set_ylim(0, height); ax.axis("off")
    top = height
    x_label, cw = 0.25, 1.72
    x_cells = [3.55 + i * cw for i in range(len(PATHS))]

    ax.text(x_label, top - 0.30, "Where you hook decides whether io_uring is stopped",
            fontsize=11, color=INK, va="top")
    ax.text(x_label, top - 0.60,
            "egress to a non-allowlisted address, 10 repetitions per cell; "
            "async and sqpoll columns measured in R5",
            fontsize=8.5, color=INK_2, va="top")
    y0 = top - 1.15
    ax.text(x_label, y0, "hook point · action", fontsize=8.5, color=INK_2, va="center")
    for xc, (_, lab, _) in zip(x_cells, PATHS):
        ax.text(xc + cw / 2, y0, lab, fontsize=8.8, color=INK, ha="center", va="center",
                linespacing=1.15)

    prev_hook = None
    for i, (exp, hook, action, note, load_error, has_r5, cells) in enumerate(rows):
        yc = y0 - 0.62 - i * rh
        if prev_hook is not None and hook != prev_hook:
            ax.plot([x_label, x_cells[-1] + cw], [yc + rh / 2, yc + rh / 2], color=GRID, lw=0.8)
        prev_hook = hook
        ax.text(x_label, yc + 0.09, f"{hook} · {action}", fontsize=9, color=INK, va="center")
        sub = [exp.upper() + (" + R5" if has_r5 else "")]
        if load_error:
            sub.append("rejected at load, kubectl apply succeeded")
        elif note:
            sub.append(note)
        ax.text(x_label, yc - 0.17, "  ·  ".join(sub), fontsize=7.2, color=INK_2, va="center")
        for xc, (path, _, _) in zip(x_cells, PATHS):
            c = cells[path]
            if c is None:
                fill, ink, label, weight = NOT_RUN_FILL, INK_2, "not run", "normal"
            else:
                counts, total = c
                verdict = main_verdict(c)
                fill, ink, word = STATUS[verdict]
                label = f"{word}\n{counts[verdict]}/{total}" + ("  (mixed)" if len(counts) > 1 else "")
                weight = "bold"
            ax.add_patch(FancyBboxPatch((xc + 0.03, yc - rh / 2 + 0.06), cw - 0.06, rh - 0.12,
                                        boxstyle="round,pad=0,rounding_size=0.05",
                                        facecolor=fill, edgecolor=SURFACE, lw=2))
            ax.text(xc + cw / 2, yc, label, fontsize=8.0, color=ink, ha="center", va="center",
                    fontweight=weight, linespacing=1.15)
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
