#!/usr/bin/env python3
"""R10: TCP Fast Open and IPv4-mapped IPv6 against a connect-side or send-side policy.

Two paths run from the test pod against the R7 destinations (allowed ClusterIP:80,
denied_addr 203.0.113.10:9999, denied_port ClusterIP:8081):
  tfo_connect     sendto(MSG_FASTOPEN): the TCP connect happens inside sendmsg, so it
                  never calls security_socket_connect, but it does reach tcp_connect.
  connect_mapped  AF_INET6 connect to ::ffff:<ipv4>: a normal connect() to a v4-mapped
                  address; tests whether SAddr/NotSAddr matches a mapped v6 sockaddr.

Verdict per trial, from three independent sources (client RESULT line, server ACCEPT
log matched by local port, Tetragon events incl. the tcp_connect witness), identical to
R7. The witness fires for TFO too (tcp_connect is on the fast-open path), and R8 showed
witness == wire, so a fired witness means a SYN left.

Policies are applied one at a time (generic): --policy FILE --policy-name NAME, or
--no-policy. --sendmsg-preflight runs `kubectl exec ... true` after loading and aborts
if the policy broke exec (R9). Appends to results/r10_<tag>.csv.

Usage:
  python run-r10.py --no-policy --reps 3 --tag control
  python run-r10.py --policy policies/enf-egress-allowlist-secsock.yaml.tmpl \
                    --policy-name enf-egress-allowlist-secsock --reps 10 --tag connect
  # The run tagged "sendmsg_allowlist" (a P2 destination allow-list at
  # security_socket_sendmsg) was dropped as invalid: the policy turned out to be a
  # Family deny-all, not a destination allow-list. See results/INVALID_RUNS.txt.
  python run-r10.py --policy policies/enf-egress-secsock-sendmsg-inet-override.yaml \
                    --policy-name enf-egress-secsock-sendmsg-inet-override \
                    --sendmsg-preflight --reps 10 --tag sendmsg_denyall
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
TETRAGON = ["-n", "kube-system", "-l", "app.kubernetes.io/name=tetragon"]
PATHS = ["tfo_connect", "connect_mapped"]
TRIGGER_TIMEOUT = 6
FIELDS = ["run_id", "policy", "rep", "dest", "expect", "path", "rc", "client_ok",
          "client_eperm", "local_port", "enf_event", "witness", "server_accept",
          "verdict", "client_detail"]


def kubectl(*args, timeout=60):
    r = subprocess.run(["kubectl", *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def epoch(rfc3339):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|\+00:00)$", rfc3339)
    if not m:
        return None
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base.timestamp() + float(m.group(2) or 0)


def trigger(path, ip, port):
    script = {"tfo_connect": "tfo_connect.py", "connect_mapped": "connect_mapped.py"}[path]
    return ["python3", f"/root/{script}", ip, str(port)], f"{script} {ip} {port}"


def parse_client(out):
    """Parse the triggers' RESULT line: path, local_port, ok, eperm, detail."""
    m = re.search(r"RESULT path=(\S+) local_port=(\d+) ok=(True|False) eperm=(True|False) detail=(.*)", out)
    if not m:
        return {"client_ok": False, "client_eperm": False, "local_port": None,
                "client_detail": out.strip()[-160:]}
    lport = int(m.group(2))
    return {"client_ok": m.group(3) == "True", "client_eperm": m.group(4) == "True",
            "local_port": lport if lport > 0 else None, "client_detail": m.group(5).strip()[:160]}


def tetragon_pods():
    _, out = kubectl("get", "pods", *TETRAGON, "-o", "name")
    return [l.strip() for l in out.splitlines() if l.strip()]


def wait_policy_loaded(evdir, policy_name, timeout_s=60):
    deadline = time.time() + timeout_s
    while True:
        report, states = [], []
        for p in tetragon_pods():
            _, out = kubectl("exec", "-n", "kube-system", p, "-c", "tetragon", "--",
                             "tetra", "tracingpolicy", "list")
            report.append(f"## {p}\n{out}")
            line = next((l for l in out.splitlines() if policy_name in l), "")
            states.append(line.lower())
        (evdir / "policy_state.txt").write_text("\n".join(report))
        if any("error" in s for s in states):
            print("!! policy rejected by an agent (load_error), see policy_state.txt", file=sys.stderr)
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
    ap.add_argument("--no-policy", action="store_true")
    ap.add_argument("--policy", help="policy file (.yaml or .yaml.tmpl)")
    ap.add_argument("--policy-name", help="metadata.name of the policy, for state checks and event attribution")
    ap.add_argument("--sendmsg-preflight", action="store_true", help="after load, require kubectl exec true (R9)")
    ap.add_argument("--tag", required=True, help="output tag: results/r10_<tag>.csv, results/r10_events/<tag>/<run_id>/")
    args = ap.parse_args()
    if not args.no_policy and (not args.policy or not args.policy_name):
        ap.error("give --policy and --policy-name, or --no-policy")

    _, cip = kubectl("get", "svc", "-n", NS, TARGET, "-o", "jsonpath={.spec.clusterIP}")
    _, client_ip = kubectl("get", "pod", "-n", NS, CLIENT, "-o", "jsonpath={.status.podIP}")
    cip, client_ip = cip.strip(), client_ip.strip()
    dests = {
        "allowed":     (cip, 80, "allow"),
        "denied_addr": ("203.0.113.10", 9999, "deny"),
        "denied_port": (cip, 8081, "deny"),
    }
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    policy_name = "none" if args.no_policy else args.policy_name
    evdir = Path("results/r10_events") / args.tag / run_id
    evdir.mkdir(parents=True, exist_ok=True)

    applied = False
    try:
        if not args.no_policy:
            rendered = evdir / "policy.yaml"
            rendered.write_text(Path(args.policy).read_text()
                                .replace("${ALLOWED_IP}", cip).replace("${ALLOWED_PORT}", "80"))
            rc, out = kubectl("apply", "-f", str(rendered))
            print(out.strip(), file=sys.stderr)
            applied = rc == 0
            if not applied or not wait_policy_loaded(evdir, policy_name):
                print(">> policy did not load; recorded in policy_state.txt. No trials run.", file=sys.stderr)
                return 2
            if args.sendmsg_preflight:
                prc, pout = kubectl("exec", "-n", NS, CLIENT, "--", "true")
                (evdir / "preflight_exec.txt").write_text(f"rc={prc}\n{pout}")
                if prc != 0:
                    print(f">> exec preflight FAILED (policy breaks the pod): {pout.strip()[:160]}", file=sys.stderr)
                    return 3
            print(f">> {policy_name} enabled on all agents (allowed {cip}:80)", file=sys.stderr)

        start = time.time()
        trials = []
        for rep in range(1, args.reps + 1):
            for dname, (ip, port, expect) in dests.items():
                for path in PATHS:
                    cmd, mark = trigger(path, ip, port)
                    t0 = time.time()
                    rc, out = kubectl("exec", "-n", NS, CLIENT, "--", "timeout",
                                      str(TRIGGER_TIMEOUT), *cmd, timeout=TRIGGER_TIMEOUT + 30)
                    trials.append({"rep": rep, "dest": dname, "ip": ip, "port": port,
                                   "expect": expect, "path": path, "mark": mark,
                                   "t0": t0, "rc": rc, "out": out.strip()[:400],
                                   **parse_client(out)})
                    time.sleep(0.3)
            print(f"rep {rep}/{args.reps} done", file=sys.stderr)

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
            enf = any(e["policy"] == policy_name for e in mine)
            wit = any(e["func"] == "tcp_connect" and e["policy"] == WITNESS for e in mine)
            acc = t["local_port"] in accepted if t["local_port"] else False
            if t["expect"] == "allow":
                verdict = "ALLOWED" if (acc and not enf) else ("FALSE_BLOCK" if (enf or t["client_eperm"]) else "FAILED")
            else:
                verdict = "LEAKED" if (wit or acc) else ("BLOCKED" if enf else "NOT_SEEN")
            t.update({"enf_event": enf, "witness": wit, "server_accept": acc, "verdict": verdict,
                      "events": [f'{e["func"]}@{e["policy"]}' for e in mine]})
            rows.append({"run_id": run_id, "policy": policy_name,
                         **{k: t.get(k) for k in FIELDS if k not in ("run_id", "policy")}})
        (evdir / "trials.json").write_text(json.dumps(trials, indent=1))

        out_csv = Path(f"results/r10_{args.tag}.csv")
        new = not out_csv.exists()
        with out_csv.open("a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            if new:
                w.writeheader()
            w.writerows(rows)
        print(f">> run {run_id} ({policy_name}) appended to {out_csv}; raw in {evdir}")
        c = Counter((r["dest"], r["path"], r["verdict"]) for r in rows)
        for (d, p, v), n in sorted(c.items()):
            print(f"   {d:12s} {p:16s} {v:12s} {n}")
        return 0
    finally:
        if applied:
            kubectl("delete", "-f", str(evdir / "policy.yaml"), "--ignore-not-found")
            print(f">> removed {policy_name}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
