#!/usr/bin/env python3
# Open N TCP connections to a local listener, measure per-connect latency.
# Each connect() triggers the policy's kprobe, so this isolates hook overhead.
import socket, sys, time
host, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
lat = []
t0 = time.perf_counter()
for _ in range(n):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    a = time.perf_counter()
    try: s.connect((host, port))
    except OSError: pass
    lat.append((time.perf_counter() - a) * 1000.0)
    s.close()
total = time.perf_counter() - t0
lat.sort()
p50 = lat[int(0.50 * len(lat))]
p99 = lat[min(int(0.99 * len(lat)), len(lat) - 1)]
print(f"total_s={total:.3f} p50_ms={p50:.4f} p99_ms={p99:.4f}")
