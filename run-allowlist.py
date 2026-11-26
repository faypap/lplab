#!/usr/bin/env python3
"""R7: does a real allow-list at security_socket_connect hold on every connect path?

One destination is allowed (the egress-target service, ClusterIP port 80); two are
denied: another address (203.0.113.10:9999) and the allowed address on another
port (<ClusterIP>:8081). Each of the four connect paths (connect(), io_uring
inline / async / sqpoll) runs against each destination REPS times from the test pod.

Ground truth per trial comes from three independent sources:
  client  what the trigger reports (python: OK / errno; io_uring: cqe->res,
          getpeername, SO_ERROR, local port)
  server  the target's own log: an ACCEPT line from the trigger's local port
  kernel  Tetragon events of the trigger's process inside the trial's time window:
          the enforcement policy's own event, and the witness
          (tcp_connect@obs-egress-tcp-connect: the kernel issued a SYN)
Verdict:
  allowed destination:  ALLOWED      server ACCEPT and no enforcement event
                        FALSE_BLOCK  enforcement event or EPERM
                        FAILED       anything else
  denied destination:   BLOCKED      enforcement event, no witness, no ACCEPT
                        LEAKED       witness or ACCEPT (a SYN left / a connection was made)
                        NOT_SEEN     neither (trigger problem)
With --no-policy the same trials run without the enforcement policy. This is the
control: denied destinations must then come out LEAKED, which shows the witness works.

Appends to results/r7_allowlist.csv (one row per trial); raw material in
results/r7_events/<run_id>/ (rendered policy, agent policy state, trials.json,
events.jsonl, target.log). The policy is always removed on exit.

Usage: python run-allowlist.py [--reps N] [--no-policy] [--exp r7]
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

NS, CLIENT, TARGET = "lptest", "egress-test", "egress-target"
WITNESS = "obs-egress-tcp-connect"
POLICY_NAME = "enf-egress-allowlist-secsock"
POLICY_TMPL = Path("policies/enf-egress-allowlist-secsock.yaml.tmpl")
TETRAGON = ["-n", "kube-system", "-l", "app.kubernetes.io/name=tetragon"]
PATHS = ["connect_tcp", "io_uring_inline", "io_uring_async", "io_uring_sqpoll"]
TRIGGER_TIMEOUT = 5
OUT_CSV = Path("results/r7_allowlist.csv")
FIELDS = ["run_id", "policy", "rep", "dest", "expect", "path", "rc", "client_ok",
          "client_eperm", "local_port", "enf_event", "witness", "server_accept",
          "verdict", "client_detail"]


def kubectl(*args, timeout=60):
    r = subprocess.run(["kubectl", *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def epoch(rfc3339):
    """'2026-11-26T12:51:01.123456789Z' or '...+00:00' -> epoch seconds (float)."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|\+00:00)$", rfc3339)
    if not m:
        return None
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base.timestamp() + float(m.group(2) or 0)


def trigger(path, ip, port):
    """Command to run in the client pod, and the marker that identifies its process."""
    if path == "connect_tcp":
        return ["python3", "/root/connect_tcp.py", ip, str(port)], f"connect_tcp.py {ip} {port}"
    mode = path.split("_", 2)[2]  # io_uring_inline -> inline
    return (["/root/io_uring_connect", ip, str(port), mode],
            f"io_uring_connect {ip} {port} {mode}")


def parse_client(path, out):
    """Client-side view: did the trigger report success, EPERM, and which local port?"""
    if path == "connect_tcp":
        m = re.search(r"OK connect\(\) to \S+ local=(\d+)", out)
        return {"client_ok": bool(m), "client_eperm": "not permitted" in out.lower(),
                "local_port": int(m.group(1)) if m else None,
                "client_detail": out.strip().splitlines()[-1] if out.strip() else ""}
    m = re.search(r"cqe->res=(-?\d+) peer=(\w+) so_error=(\d+) local=(-?\d+)", out)
    if not m:
        return {"client_ok": False, "client_eperm": False, "local_port": None,
                "client_detail": out.strip()[-120:]}
    res, peer, lport = int(m.group(1)), m.group(2), int(m.group(4))
    return {"client_ok": res == 0 and peer == "connected", "client_eperm": res == -1,
            "local_port": lport if lport > 0 else None, "client_detail": m.group(0)}


def tetragon_pods():
    _, out = kubectl("get", "pods", *TETRAGON, "-o", "name")
    return [l.strip() for l in out.splitlines() if l.strip()]


def wait_policy_loaded(evdir, timeout_s=60):
    """Poll every agent's view of the policy; abort on load errors. Returns True if enabled."""
    deadline = time.time() + timeout_s
    while True:
        report, states = [], []
        for p in tetragon_pods():
            _, out = kubectl("exec", "-n", "kube-system", p, "-c", "tetragon", "--",
                             "tetra", "tracingpolicy", "list")
            report.append(f"## {p}\n{out}")
            line = next((l for l in out.splitlines() if POLICY_NAME in l), "")
            states.append(line.lower())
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
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--no-policy", action="store_true", help="control run without the policy")
    ap.add_argument("--exp", default="r7", help="output prefix (results/<exp>_allowlist.csv, results/<exp>_events/)")
    args = ap.parse_args()

    _, cip = kubectl("get", "svc", "-n", NS, TARGET, "-o", "jsonpath={.spec.clusterIP}")
    _, client_ip = kubectl("get", "pod", "-n", NS, CLIENT, "-o", "jsonpath={.status.podIP}")
    cip, client_ip = cip.strip(), client_ip.strip()
    dests = {
        "allowed":     (cip, 80, "allow"),
        "denied_addr": ("203.0.113.10", 9999, "deny"),
        "denied_port": (cip, 8081, "deny"),
    }
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    policy_label = "none" if args.no_policy else POLICY_NAME
    evdir = Path(f"results/{args.exp}_events") / run_id
    evdir.mkdir(parents=True, exist_ok=True)
    rendered = evdir / "policy.yaml"

    applied = False
    try:
        if not args.no_policy:
            rendered.write_text(POLICY_TMPL.read_text()
                                .replace("${ALLOWED_IP}", cip).replace("${ALLOWED_PORT}", "80"))
            rc, out = kubectl("apply", "-f", str(rendered))
            print(out.strip(), file=sys.stderr)
            applied = rc == 0
            if not applied or not wait_policy_loaded(evdir):
                return 1
            print(f">> {POLICY_NAME} enabled on all agents (allowed {cip}:80)", file=sys.stderr)

        start = time.time()
        trials = []
        for rep in range(1, args.reps + 1):
            for dname, (ip, port, expect) in dests.items():
                for path in PATHS:
                    cmd, mark = trigger(path, ip, port)
                    t0 = time.time()
                    rc, out = kubectl("exec", "-n", NS, CLIENT, "--", "timeout",
                                      str(TRIGGER_TIMEOUT), *cmd, timeout=TRIGGER_TIMEOUT + 30)
                    t1 = time.time()
                    trials.append({"rep": rep, "dest": dname, "ip": ip, "port": port,
                                   "expect": expect, "path": path, "mark": mark,
                                   "t0": t0, "t1": t1, "rc": rc, "out": out.strip()[:400],
                                   **parse_client(path, out)})
                    time.sleep(0.3)
            print(f"rep {rep}/{args.reps} done", file=sys.stderr)

        # Kernel view: one log fetch for the whole run, attributed by marker + time window.
        time.sleep(10)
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
            events.append({"t": epoch(ev.get("time", "")) or 0.0,
                           "func": e.get("function_name"), "policy": e.get("policy_name"),
                           "text": f'{proc.get("binary", "")} {proc.get("arguments", "")}'})
        (evdir / "events.jsonl").write_text("\n".join(raw) + "\n")

        # Server view: ACCEPT lines from the client pod since the run started.
        _, tlog = kubectl("exec", "-n", NS, TARGET, "--", "cat", "/root/target.log")
        (evdir / "target.log").write_text(tlog)
        accepted = set()
        for line in tlog.splitlines():
            m = re.match(r"(\S+) ACCEPT ([\d.]+):(\d+)$", line)
            if m and m.group(2) == client_ip and (epoch(m.group(1)) or 0) >= start - 1:
                accepted.add(int(m.group(3)))

        rows = []
        for i, t in enumerate(trials):
            lo = t["t0"] - 0.2
            hi = trials[i + 1]["t0"] if i + 1 < len(trials) else float("inf")
            mine = [e for e in events if lo <= e["t"] < hi and t["mark"] in e["text"]]
            enf = any(e["policy"] == POLICY_NAME for e in mine)
            wit = any(e["func"] == "tcp_connect" and e["policy"] == WITNESS for e in mine)
            acc = t["local_port"] in accepted if t["local_port"] else False
            if t["expect"] == "allow":
                if acc and not enf:
                    verdict = "ALLOWED"
                elif enf or t["client_eperm"]:
                    verdict = "FALSE_BLOCK"
                else:
                    verdict = "FAILED"
            else:
                if wit or acc:
                    verdict = "LEAKED"
                elif enf:
                    verdict = "BLOCKED"
                else:
                    verdict = "NOT_SEEN"
            t.update({"enf_event": enf, "witness": wit, "server_accept": acc,
                      "verdict": verdict, "events": [f'{e["func"]}@{e["policy"]}' for e in mine]})
            rows.append({"run_id": run_id, "policy": policy_label, **{k: t.get(k) for k in FIELDS
                         if k not in ("run_id", "policy")}})
        (evdir / "trials.json").write_text(json.dumps(trials, indent=1))

        out_csv = Path(f"results/{args.exp}_allowlist.csv")
        new = not out_csv.exists()
        with out_csv.open("a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            if new:
                w.writeheader()
            w.writerows(rows)

        print(f">> run {run_id} ({policy_label}) appended to {out_csv}; raw in {evdir}")
        c = Counter((r["dest"], r["path"], r["verdict"]) for r in rows)
        for (d, p, v), n in sorted(c.items()):
            print(f"   {d:12s} {p:16s} {v:12s} {n}")
        return 0
    finally:
        if applied:
            kubectl("delete", "-f", str(rendered), "--ignore-not-found")
            print(f">> removed {POLICY_NAME}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
