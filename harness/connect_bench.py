#!/usr/bin/env python3
"""Open N TCP connections to a local listener and measure per-connect latency.

Each connect() goes through sys_connect and tcp_connect, so the difference
between policy conditions isolates the hook overhead.

Changes vs. v1:
  - failed connects are counted (n_err) and EXCLUDED from the latency stats,
    so a missing listener can no longer produce plausible-looking numbers;
  - WARMUP connects are made first and not measured;
  - output is one JSON line with more percentiles;
  - max latency, number of connects slower than 200 ms, and the change in the
    pod's TCP counters during the run (SYN retransmits, listen-queue overflows
    and drops), to diagnose rare ~1 s stalls (initial SYN retransmit timeout).

Usage: connect_bench.py HOST PORT N [WARMUP]
"""
import json
import socket
import sys
import time


SLOW_MS = 200.0


def tcp_counters():
    """Selected TCP counters of this network namespace (/proc/net/{snmp,netstat})."""
    want = {("Tcp", "RetransSegs"), ("TcpExt", "TCPSynRetrans"),
            ("TcpExt", "ListenOverflows"), ("TcpExt", "ListenDrops")}
    out = {}
    for path in ("/proc/net/snmp", "/proc/net/netstat"):
        try:
            lines = open(path).read().splitlines()
        except OSError:
            continue
        for head, vals in zip(lines[::2], lines[1::2]):
            prefix, names = head.split(":", 1)
            for name, val in zip(names.split(), vals.split(":", 1)[1].split()):
                if (prefix, name) in want:
                    out[name] = int(val)
    return out


def pct(sorted_vals, q):
    return sorted_vals[min(int(q * len(sorted_vals)), len(sorted_vals) - 1)]


def one_connect(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    a = time.perf_counter()
    try:
        s.connect((host, port))
        ok = True
    except OSError:
        ok = False
    dt = (time.perf_counter() - a) * 1000.0
    s.close()
    return ok, dt


def main():
    host, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    warmup = int(sys.argv[4]) if len(sys.argv) > 4 else 100
    for _ in range(warmup):
        one_connect(host, port)
    lat, n_err = [], 0
    c0 = tcp_counters()
    t0 = time.perf_counter()
    for _ in range(n):
        ok, dt = one_connect(host, port)
        if ok:
            lat.append(dt)
        else:
            n_err += 1
    total = time.perf_counter() - t0
    c1 = tcp_counters()
    out = {"n": n, "n_ok": len(lat), "n_err": n_err, "total_s": round(total, 4)}
    if lat:
        lat.sort()
        out.update({
            "mean_ms": round(sum(lat) / len(lat), 5),
            "p50_ms": round(pct(lat, 0.50), 5),
            "p90_ms": round(pct(lat, 0.90), 5),
            "p99_ms": round(pct(lat, 0.99), 5),
            "max_ms": round(lat[-1], 3),
            "n_slow": sum(1 for v in lat if v > SLOW_MS),
        })
    for k in ("TCPSynRetrans", "RetransSegs", "ListenOverflows", "ListenDrops"):
        out["d_" + k] = c1.get(k, 0) - c0.get(k, 0) if k in c0 else None
    print(json.dumps(out))


if __name__ == "__main__":
    main()
