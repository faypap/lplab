# lplab — Measuring the coverage of Kubernetes runtime-security policies

**Finding (one line):** an egress policy anchored at the `connect` *system call* is
blind to the *same TCP connection* made through **io_uring**, which never calls
`connect()`. The same policy anchored at the kernel function `tcp_connect` catches it.

## Why it matters
Runtime-security tools (Tetragon, Falco, seccomp, ...) let you write allow/deny
policies, but their coverage depends on *where* they hook. Syscall-layer policies
— including seccomp — are mechanism-specific: they miss equivalent kernel paths that
reach the same effect. This repo measures that gap systematically, for one target
(outbound network connections), on Tetragon.

## Result (reproducible via `./run-matrix.sh`)

| path          | mechanism      | sys_connect (narrow) | tcp_connect (wide) |
|---------------|----------------|----------------------|--------------------|
| connect_tcp   | connect()      | seen                 | seen               |
| io_uring_conn | io_uring       | **MISSED**           | seen               |
| sendto_udp    | sendto() UDP   | MISSED               | MISSED             |
| raw_socket    | raw IP (Scapy) | MISSED               | MISSED             |

Environment: kind, Ubuntu 24.04 arm64 (kernel 6.8), Tetragon v1.8.

## Design
- `data/targets.yaml` — equivalence table: one security target, several kernel paths.
- `harness/`          — one minimal trigger per path (Python + Scapy + a liburing helper).
- `policies/`         — the same intent at two hook points (syscall vs kernel function),
                         in observation and enforcement mode.
- `run-matrix.sh`     — runs every path, records which policy's hook fired, prints the matrix.

## Threat model
Attacker has code execution inside a container (post-exploitation); no host root; cannot
load their own BPF/kernel modules. Goal: egress without being seen/blocked.

## Related work
ARMO "Curing" (io_uring rootkit), Phantom attack (DEF CON 29), TOCTOU on kernel
telemetry, Kubernetes Security Profiles Operator / KubeArmor. Contribution here is a
systematic, repeatable *measurement* of policy coverage by hook point — not a new tool.

## Status / roadmap
- [x] E1 — egress coverage matrix (this table)
- [ ] E2 — enforcement: show the io_uring path escapes a Sigkill policy
- [ ] E-OH — enforcement overhead (p50/p99 latency, Tetragon CPU)
- [ ] Future: exec & file-write targets, LSM-hook policies, static coverage checker
