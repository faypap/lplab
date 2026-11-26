#!/usr/bin/env python3
"""R8: compare the harness's kernel witness with SYN packets seen on the wire.

Input: a run directory written by run-wire.sh, containing
  capture.txt   tcpdump -r capture.pcap -nn -tt (captured on the Lima VM with -i any)
  manifest.txt  one line per sub-run: "enforce <policy> <evdir>" or "allowlist <label> <evdir>"
Trials come from the sub-runs: run-enforce.sh writes <evdir>/trial_starts.txt
("rep path epoch") and the verdicts to results/r8_enforce_<policy>.csv; run-allowlist.py
writes <evdir>/trials.json. Each trial's window runs from its start to the next trial's
start (trials never overlap). Per trial we count SYNs (flags exactly [S]) to the trial's
destination on every host interface and keep the maximum over interfaces, because one
packet is seen on several interfaces (node veth, bridge, uplink).

Output: <run dir>/r8_wire.csv (one row per trial) and a summary on stdout:
verdict x witness x wire, plus the SYN-count distribution per verdict.
Usage: python analysis/r8_wire.py results/r8_wire/<run_id>
"""
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

SYN_LINE = re.compile(r"^(\d+\.\d+)\s+(\S+)\s.*?IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > "
                      r"(\d+\.\d+\.\d+\.\d+)\.(\d+): Flags \[([^\]]*)\]")
DENIED_ADDR = ("203.0.113.10", 9999)


def load_syns(path):
    syns = []
    for line in path.read_text().splitlines():
        m = SYN_LINE.match(line)
        if m and m.group(7) == "S":
            syns.append({"t": float(m.group(1)), "iface": m.group(2),
                         "dst": (m.group(5), int(m.group(6)))})
    return syns


def load_trials(run_dir):
    trials = []
    for line in (run_dir / "manifest.txt").read_text().splitlines():
        kind, label, evdir = line.split()
        evdir = Path(evdir)
        if kind == "enforce":
            rows = {}
            with open(f"results/r8_enforce_{label}.csv") as f:
                for r in csv.DictReader(f):
                    if r["run_id"] == evdir.name:
                        rows[(r["rep"], r["path"])] = r
            for l in (evdir / "trial_starts.txt").read_text().splitlines():
                rep, path, t0 = l.split()
                r = rows.get((rep, path))
                if r is None:
                    continue
                trials.append({"source": "enforce", "policy": label, "rep": rep, "path": path,
                               "dest": "denied_addr", "dst": DENIED_ADDR, "t0": float(t0),
                               "verdict": r["outcome"], "witness": r["witness_tcp_connect"] == "yes"})
        elif kind == "allowlist":
            for t in json.loads((evdir / "trials.json").read_text()):
                trials.append({"source": "allowlist", "policy": label, "rep": str(t["rep"]),
                               "path": t["path"], "dest": t["dest"], "dst": (t["ip"], int(t["port"])),
                               "t0": t["t0"], "verdict": t["verdict"], "witness": bool(t["witness"])})
    return sorted(trials, key=lambda t: t["t0"])


def main():
    import sys as _sys
    if len(_sys.argv) < 2 or _sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return
    run_dir = Path(sys.argv[1])
    syns = load_syns(run_dir / "capture.txt")
    trials = load_trials(run_dir)
    out = []
    for i, t in enumerate(trials):
        hi = trials[i + 1]["t0"] if i + 1 < len(trials) else float("inf")
        if t["dest"] == "allowed":
            n, ifaces = None, ""          # allowed traffic is not captured (filter: denied destinations only)
        else:
            per_if = Counter(s["iface"] for s in syns if t["t0"] <= s["t"] < hi and s["dst"] == t["dst"])
            n = max(per_if.values()) if per_if else 0
            ifaces = ",".join(sorted(per_if))
        out.append({**{k: t[k] for k in ("source", "policy", "rep", "path", "dest", "verdict", "witness")},
                    "wire_syns": "" if n is None else n, "wire": "" if n is None else n > 0,
                    "agree": "" if n is None else (n > 0) == t["witness"], "ifaces": ifaces,
                    "t0": f'{t["t0"]:.3f}'})
    with open(run_dir / "r8_wire.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader(); w.writerows(out)

    print(f"{len(syns)} SYN lines in capture, {len(trials)} trials")
    print("\n== policy / dest / path / verdict : witness -> wire SYN counts ==")
    groups = defaultdict(list)
    for r in out:
        if r["wire_syns"] == "":
            continue
        groups[(r["policy"], r["dest"], r["path"], r["verdict"], r["witness"])].append(r["wire_syns"])
    for (pol, dest, path, verdict, wit), ns in sorted(groups.items()):
        print(f"  {pol:38s} {dest:12s} {path:16s} {verdict:18s} witness={str(wit):5s} syns={sorted(ns)}")
    checked = [r for r in out if r["agree"] != ""]
    agree = sum(1 for r in checked if r["agree"])
    print(f"\nwitness/wire agreement: {agree}/{len(checked)} trials")
    print("SYN count by verdict:", {v: dict(Counter(r["wire_syns"] for r in checked if r["verdict"] == v))
                                    for v in sorted({r["verdict"] for r in checked})})
    print("interfaces seen:", sorted({i for r in checked for i in r["ifaces"].split(",") if i}))


if __name__ == "__main__":
    main()
