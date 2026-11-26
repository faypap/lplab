#!/usr/bin/env python3
"""Figure 5: where egress enforcement holds, on the connect side (TCP) and the send side
(UDP / packet socket), per hook point x action and per kernel path.

Connect panel (rows from R2/R4/R5/R7):
  connect() and io_uring inline columns: the policy's own run (R2 or R4);
  io_uring async / sqpoll columns: R5; verdicts recomputed exactly as in plot_r4_matrix.py.
  The allow-list row comes from R7 (latest policy run, denied destinations only; the allowed
  destination is reported in a footnote).
Send panel (rows from R9, latest run per policy, verdict column of results/r9_udp.csv).
Status palette with symbol + word (never colour alone), shared with figure 4.
Writes figures/egress_matrix.{pdf,png}.

Usage: python analysis/plot_egress_matrix.py [--results-dir DIR] [--out-dir DIR]
"""
import argparse
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import FancyBboxPatch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plot_r4_matrix as m  # noqa: E402  (reuse loaders, classify, palette)

STATUS = dict(m.STATUS)
STATUS["LEAKED"] = STATUS["ESCAPED"]
NO_DATA = (m.NOT_RUN_FILL, m.INK_2, "no data")

CONNECT_COLS = [("connect_tcp", "connect()"),
                ("io_uring_conn", "io_uring\ninline"),
                ("io_uring_async", "io_uring async\n(iou-wrk)"),
                ("io_uring_sqpoll", "io_uring sqpoll\n(iou-sqp)")]
SEND_COLS = [("sendto_udp", "sendto()"),
             ("udp_connected", "connect()\n+ send()"),
             ("io_uring_inline", "io_uring sendmsg\ninline"),
             ("io_uring_async", "io_uring sendmsg\nasync"),
             ("raw_packet", "packet socket\n(Scapy)")]
# connect rows: (label, source note, experiment, policy) ; "r7" = allow-list row
CONNECT_ROWS = [
    ("sys_connect · Override + Sigkill", "R2 + R5", "r2", "enf-egress-syscall-connect-override"),
    ("tcp_connect · Sigkill", "R4 + R5", "r4", "enf-egress-tcp-connect-sigkill"),
    ("security_socket_connect · Override (deny-all)", "R4 + R5", "r4", "enf-egress-secsock-override"),
    ("security_socket_connect · Override (allow-list)", "R7, denied destinations only", "r7", "enf-egress-allowlist-secsock"),
]
SEND_ROWS = [
    ("sendto / sendmsg / sendmmsg · Override", "R9, syscalls", "enf-egress-syscall-send-override"),
    ("security_socket_sendmsg · Override", "R9, IP + packet sockets", "enf-egress-secsock-sendmsg-inet-override"),
]
R7_PATH = {"connect_tcp": "connect_tcp", "io_uring_conn": "io_uring_inline",
           "io_uring_async": "io_uring_async", "io_uring_sqpoll": "io_uring_sqpoll"}


def counts(verdicts):
    v = pd.Series(list(verdicts))
    return (v.value_counts().to_dict(), len(v)) if len(v) else None


def drop_invalid(df, results_dir):
    """Drop the runs listed in results/INVALID_RUNS.txt (first column = run_id)."""
    import pathlib
    f = pathlib.Path(results_dir) / "INVALID_RUNS.txt"
    if not f.exists():
        return df
    bad = {l.split()[0] for l in f.read_text().splitlines() if l.strip() and not l.startswith("#")}
    return df[~df["run_id"].isin(bad)]


def latest(df, policy):
    sub = df[df["policy"] == policy]
    if sub.empty:
        return None
    return sub[sub["run_id"] == sorted(sub["run_id"].unique())[-1]]


def connect_cells(rd, exp, policy):
    if exp == "r7":
        df = pd.read_csv(rd / "r7_allowlist.csv", dtype={"run_id": str})
        df = drop_invalid(df, rd)
        run = latest(df, policy)
        allowed = None
        cells = {}
        for col, _ in CONNECT_COLS:
            if run is None:
                cells[col] = None
                continue
            r = run[run["path"] == R7_PATH[col]]
            cells[col] = counts(r[r["expect"] == "deny"]["verdict"])
        if run is not None:
            a = run[run["expect"] == "allow"]
            allowed = ((a["verdict"] == "ALLOWED").sum(), len(a))
        return cells, allowed
    own = m.load_run(rd, exp, policy)
    r5 = m.load_run(rd, "r5", policy)
    cells = {}
    for col, _ in CONNECT_COLS:
        df = own[1] if (own and col in ("connect_tcp", "io_uring_conn")) else (r5[1] if r5 else None)
        cells[col] = m.cell(df, col)
    return cells, None


def send_cells(rd, policy):
    df = pd.read_csv(rd / "r9_udp.csv", dtype={"run_id": str})
    df = drop_invalid(df, rd)
    run = latest(df, policy)
    return {col: (counts(run[run["path"] == col]["verdict"]) if run is not None else None)
            for col, _ in SEND_COLS}


def draw_cell(ax, x, y, w, h, c):
    if c is None:
        fill, ink, label, weight = (*NO_DATA, "normal")
    else:
        cnt, total = c
        verdict = max(cnt, key=cnt.get)
        fill, ink, word = STATUS.get(verdict, NO_DATA)
        label = f"{word}\n{cnt[verdict]}/{total}" + ("  (mixed)" if len(cnt) > 1 else "")
        weight = "bold"
    ax.add_patch(FancyBboxPatch((x + 0.03, y - h / 2 + 0.06), w - 0.06, h - 0.12,
                                boxstyle="round,pad=0,rounding_size=0.05",
                                facecolor=fill, edgecolor=m.SURFACE, lw=2))
    ax.text(x + w / 2, y, label, fontsize=7.8, color=ink, ha="center", va="center",
            fontweight=weight, linespacing=1.15)


def draw_panel(ax, y, title, cols, rows, x_label, x0, cw, rh):
    """rows: list of (label, note, cells). Returns the y below the panel."""
    ax.text(x_label, y, title, fontsize=10, color=m.INK, va="center", fontweight="bold")
    y -= 0.55
    ax.text(x_label, y, "hook point · action", fontsize=8.3, color=m.INK_2, va="center")
    for i, (_, lab) in enumerate(cols):
        ax.text(x0 + i * cw + cw / 2, y, lab, fontsize=8.3, color=m.INK, ha="center",
                va="center", linespacing=1.15)
    y -= 0.62
    for label, note, cells in rows:
        ax.text(x_label, y + 0.09, label, fontsize=8.8, color=m.INK, va="center")
        ax.text(x_label, y - 0.17, note, fontsize=7.1, color=m.INK_2, va="center")
        for i, (col, _) in enumerate(cols):
            draw_cell(ax, x0 + i * cw, y, cw, rh, cells[col])
        y -= rh
    return y


def plot(rd, out_dir):
    connect_rows, allowed_note = [], None
    for label, note, exp, policy in CONNECT_ROWS:
        cells, allowed = connect_cells(rd, exp, policy)
        if allowed:
            allowed_note = allowed
        connect_rows.append((label, note, cells))
    send_rows = [(label, note, send_cells(rd, policy)) for label, note, policy in SEND_ROWS]

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    rh, cw, x_label, x0 = 0.66, 1.55, 0.25, 3.55
    width = x0 + len(SEND_COLS) * cw + 0.25
    n_rows = len(connect_rows) + len(send_rows)
    height = 1.15 + 2 * (0.55 + 0.62) + 0.35 + n_rows * rh + 0.3
    fig = plt.figure(figsize=(width, height), facecolor=m.SURFACE)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, width); ax.set_ylim(0, height); ax.axis("off")

    ax.text(x_label, height - 0.30, "Egress enforcement holds at the LSM hooks, not at the syscalls",
            fontsize=11.5, color=m.INK, va="top")
    ax.text(x_label, height - 0.62, "test pod → non-allowlisted destination; each cell: verdict over "
            "its repetitions (packets on the wire validated in R8, R9)", fontsize=8.3, color=m.INK_2, va="top")
    y = height - 1.15
    y = draw_panel(ax, y, "Connect (TCP)", CONNECT_COLS, connect_rows, x_label, x0, cw, rh)
    ax.plot([x_label, width - 0.25], [y + rh / 2 - 0.12, y + rh / 2 - 0.12], color=m.GRID, lw=0.8)
    y -= 0.35
    y = draw_panel(ax, y, "Send (UDP / packet socket)", SEND_COLS, send_rows, x_label, x0, cw, rh)

    foot = "Kernel 6.8 arm64, Tetragon 1.8, kind. Data: results/r{2,4,5,7,9}_*.csv."
    if allowed_note:
        foot = (f"R7 row: the allowed destination connected in {allowed_note[0]}/{allowed_note[1]} "
                "trials (server log). " + foot)
    ax.text(x_label, 0.28, foot, fontsize=7.1, color=m.INK_2, va="center")

    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(out_dir / f"egress_matrix.{ext}", dpi=200, facecolor=m.SURFACE)
    print(f"wrote {out_dir}/egress_matrix.{{pdf,png}}")
    for label, note, cells in connect_rows + send_rows:
        summary = ", ".join(f"{k}={max(v[0], key=v[0].get)} {max(v[0].values())}/{v[1]}" if v else f"{k}=none"
                            for k, v in cells.items())
        print(f"  {label} [{note}]: {summary}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results-dir", type=Path, default=m.ROOT / "results")
    ap.add_argument("--out-dir", type=Path, default=m.ROOT / "figures")
    args = ap.parse_args()
    plot(args.results_dir, args.out_dir)


if __name__ == "__main__":
    main()
