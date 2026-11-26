#!/usr/bin/env python3
"""R9: UDP and packet-socket egress, syscall-level vs LSM-level enforcement.

Five egress paths from the test pod to 203.0.113.10:9999, each sending exactly one packet:
  sendto_udp       python sendto() on an unconnected UDP socket
  udp_connected    python connect() + send() on a UDP socket
  io_uring_inline  io_uring IORING_OP_SENDMSG (no send syscall), inline
  io_uring_async   same, IOSQE_ASYNC (io-wq worker)
  raw_packet       Scapy send() of a crafted TCP SYN (AF_PACKET socket)
Ground truth is the wire: tcpdump on the Lima VM (validated as a witness in R8) counts
packets to 203.0.113.10 in each trial's window (trial start -> next trial start),
maximum over interfaces. Tetragon events of the trigger's process show whether the
enforcement policy fired; the client output shows EPERM.
Verdict: BLOCKED   no packet on the wire, and an enforcement event or EPERM
         ESCAPED   at least one packet on the wire
         NOT_SENT  no packet, no event, no EPERM (trigger problem)
         EXEC_FAILED  kubectl exec itself failed, the trigger never ran
With a policy, a preflight `kubectl exec <pod> -- true` must succeed before measuring.

Usage: python run-udp.py --policy policies/<p>.yaml [--reps N]
       python run-udp.py --no-policy [--reps N]      (control)
Appends to results/r9_udp.csv; raw material in results/r9_events/<run_id>/
(policy.yaml, policy_state.txt, trials.json, events.jsonl, capture.pcap, capture.txt).
The policy is always removed and tcpdump always stopped on exit.
"""
import argparse
import csv
import json
import re
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml

NS, CLIENT = "lptest", "egress-test"
DST_IP, DST_PORT = "203.0.113.10", 9999
TETRAGON = ["-n", "kube-system", "-l", "app.kubernetes.io/name=tetragon"]
TRIGGER_TIMEOUT = 10
OUT_CSV = Path("results/r9_udp.csv")
FIELDS = ["run_id", "policy", "rep", "path", "rc", "client_eperm", "enf_event",
          "wire_packets", "verdict", "client_detail"]
PATHS = {
    "sendto_udp":      (["python3", "/root/sendto_udp.py"], "sendto_udp.py"),
    "udp_connected":   (["python3", "/root/udp_connected.py"], "udp_connected.py"),
    "io_uring_inline": (["/root/io_uring_udp"], "io_uring_udp", "inline"),
    "io_uring_async":  (["/root/io_uring_udp"], "io_uring_udp", "async"),
    "raw_packet":      (["python3", "/root/raw_socket.py"], "raw_socket.py"),
}
WIRE_LINE = re.compile(r"^(\d+\.\d+)\s+(\S+)\s.*? > 203\.0\.113\.10\.9999: ")


def kubectl(*args, timeout=60):
    r = subprocess.run(["kubectl", *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def epoch(rfc3339):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|\+00:00)$", rfc3339 or "")
    if not m:
        return None
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base.timestamp() + float(m.group(2) or 0)


def command(path):
    spec = PATHS[path]
    cmd = spec[0] + [DST_IP, str(DST_PORT)] + list(spec[2:])
    mark = f"{spec[1]} {DST_IP} {DST_PORT}" + (f" {spec[2]}" if len(spec) > 2 else "")
    return cmd, mark


def tetragon_pods():
    _, out = kubectl("get", "pods", *TETRAGON, "-o", "name")
    return [l.strip() for l in out.splitlines() if l.strip()]


def wait_policy_loaded(evdir, name, timeout_s=60):
    deadline = time.time() + timeout_s
    while True:
        report, states = [], []
        for p in tetragon_pods():
            _, out = kubectl("exec", "-n", "kube-system", p, "-c", "tetragon", "--",
                             "tetra", "tracingpolicy", "list")
            report.append(f"## {p}\n{out}")
            states.append(next((l for l in out.splitlines() if name in l), "").lower())
        (evdir / "policy_state.txt").write_text("\n".join(report))
        if any("error" in s for s in states):
            print("!! policy rejected by an agent, see policy_state.txt", file=sys.stderr)
            return False
        if states and all("enabled" in s for s in states):
            return True
        if time.time() > deadline:
            print("!! policy not enabled on all agents within timeout", file=sys.stderr)
            return False
        time.sleep(3)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--policy", type=Path)
    g.add_argument("--no-policy", action="store_true")
    ap.add_argument("--reps", type=int, default=10)
    args = ap.parse_args()

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evdir = Path("results/r9_events") / run_id
    evdir.mkdir(parents=True, exist_ok=True)
    name = "none"
    if args.policy:
        name = yaml.safe_load(args.policy.read_text())["metadata"]["name"]
        (evdir / "policy.yaml").write_text(args.policy.read_text())
    tmp_pcap = f"/tmp/r9_capture_{run_id}.pcap"
    applied, tcpdump = False, None
    try:
        if args.policy:
            rc, out = kubectl("apply", "-f", str(args.policy))
            print(out.strip(), file=sys.stderr)
            applied = rc == 0
            if not applied or not wait_policy_loaded(evdir, name):
                return 1
            print(f">> {name} enabled on all agents", file=sys.stderr)
            rc, out = kubectl("exec", "-n", NS, CLIENT, "--", "true")
            (evdir / "preflight_exec.txt").write_text(f"rc={rc}\n{out}")
            if rc != 0:
                print("!! kubectl exec into the test pod fails with this policy loaded "
                      "(see preflight_exec.txt); not measuring", file=sys.stderr)
                return 1
            print(">> preflight: kubectl exec works with the policy loaded", file=sys.stderr)

        tcpdump = subprocess.Popen(["sudo", "tcpdump", "-i", "any", "-nn", "-U", "-Z", "root",
                                    "-w", tmp_pcap, f"dst host {DST_IP}"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        time.sleep(3)
        if tcpdump.poll() is not None:
            print("!! tcpdump did not start: " + tcpdump.stderr.read().decode(), file=sys.stderr)
            return 1

        start = time.time()
        trials = []
        for rep in range(1, args.reps + 1):
            for path in PATHS:
                cmd, mark = command(path)
                t0 = time.time()
                rc, out = kubectl("exec", "-n", NS, CLIENT, "--", "timeout", str(TRIGGER_TIMEOUT),
                                  *cmd, timeout=TRIGGER_TIMEOUT + 30)
                trials.append({"rep": rep, "path": path, "mark": mark, "t0": t0, "rc": rc,
                               "out": out.strip()[:300],
                               "client_eperm": ("not permitted" in out.lower()) or ("cqe->res=-1" in out),
                               "client_detail": out.strip().splitlines()[-1] if out.strip() else ""})
                time.sleep(0.5)
            print(f"rep {rep}/{args.reps} done", file=sys.stderr)
        time.sleep(3)
    finally:
        if tcpdump is not None:
            subprocess.run(["sudo", "pkill", "-INT", "-f", tmp_pcap])
            tcpdump.wait(timeout=20)
        if applied:
            kubectl("delete", "-f", str(args.policy), "--ignore-not-found")
            print(f">> removed {name}", file=sys.stderr)

    # Wire view.
    subprocess.run(["sudo", "cp", tmp_pcap, str(evdir / "capture.pcap")], check=True)
    subprocess.run(["sudo", "chown", f"{subprocess.getoutput('id -u')}:{subprocess.getoutput('id -g')}",
                    str(evdir / "capture.pcap")], check=True)
    subprocess.run(["sudo", "rm", "-f", tmp_pcap])
    txt = subprocess.run(["tcpdump", "-r", str(evdir / "capture.pcap"), "-nn", "-tt"],
                         capture_output=True, text=True).stdout
    (evdir / "capture.txt").write_text(txt)
    packets = [(float(m.group(1)), m.group(2)) for l in txt.splitlines() if (m := WIRE_LINE.match(l))]

    # Kernel view: enforcement events of the trigger's process in the trial window.
    time.sleep(7)
    since = datetime.fromtimestamp(start - 5, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _, logs = kubectl("logs", *TETRAGON, "-c", "export-stdout", "--tail=-1",
                      f"--since-time={since}", "--max-log-requests=10", timeout=300)
    events, raw = [], []
    for line in logs.splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        e = ev.get("process_kprobe") or ev.get("process_lsm")
        if not e or e.get("process", {}).get("pod", {}).get("name") != CLIENT:
            continue
        raw.append(line)
        proc = e["process"]
        events.append({"t": epoch(ev.get("time")) or 0.0, "func": e.get("function_name"),
                       "policy": e.get("policy_name"),
                       "text": f'{proc.get("binary", "")} {proc.get("arguments", "")}'})
    (evdir / "events.jsonl").write_text("\n".join(raw) + "\n")

    rows = []
    for i, t in enumerate(trials):
        hi = trials[i + 1]["t0"] if i + 1 < len(trials) else float("inf")
        per_if = Counter(ifc for ts, ifc in packets if t["t0"] <= ts < hi)
        n = max(per_if.values()) if per_if else 0
        enf = any(e["policy"] == name and t["t0"] - 0.2 <= e["t"] < hi and t["mark"] in e["text"]
                  for e in events)
        if "error executing command in container" in t["out"]:
            verdict = "EXEC_FAILED"
        elif n > 0:
            verdict = "ESCAPED"
        elif enf or t["client_eperm"]:
            verdict = "BLOCKED"
        else:
            verdict = "NOT_SENT"
        t.update({"enf_event": enf, "wire_packets": n, "verdict": verdict,
                  "ifaces": sorted(per_if)})
        rows.append({"run_id": run_id, "policy": name, **{k: t.get(k) for k in FIELDS
                     if k not in ("run_id", "policy")}})
    (evdir / "trials.json").write_text(json.dumps(trials, indent=1))
    new = not OUT_CSV.exists()
    with OUT_CSV.open("a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        w.writerows(rows)

    print(f">> run {run_id} ({name}) appended to {OUT_CSV}; raw in {evdir}")
    c = Counter((r["path"], r["verdict"], f"pkts={r['wire_packets']}", f"enf={r['enf_event']}",
                 f"eperm={r['client_eperm']}") for r in rows)
    for k, v in sorted(c.items()):
        print("   " + "  ".join(f"{x:16s}" for x in k) + f" {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
