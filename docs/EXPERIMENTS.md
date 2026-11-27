# lplab: experiment details

Full results for every experiment, moved here from the README so that the README stays short.
Summary, reproduction commands and environment: [`README.md`](../README.md).

## Why it matters

Runtime-security tools (Tetragon, Falco, seccomp, …) let you write allow/deny policies, but what a
policy actually covers depends on **where it hooks**, not on what it says. A policy at the syscall
layer (and seccomp is syscall-layer by construction) is tied to one *mechanism* for reaching an
effect. The kernel often offers several equivalent mechanisms: io_uring, packet sockets, kernel
helper threads. This repo measures that gap systematically for one security target (outbound
traffic to non-allowlisted destinations) on Tetragon.

The contribution is a **repeatable measurement** of policy coverage by hook point and enforcement
action, checked on the wire. It is not a new tool, and not the discovery of io_uring evasion itself
(see [Related work](#related-work)).

## Threat model details

- **Attacker:** code execution inside a container (post-exploitation), as root inside the container
  with the runtime's default capabilities (our test pod: uid 0, `CAP_NET_RAW` included). No root on
  the host, cannot load their own BPF programs or kernel modules. io_uring needs no capability; the
  packet-socket path (Scapy, AF_PACKET) needs `CAP_NET_RAW`, which Pod Security "restricted" removes
  (it requires dropping ALL capabilities).
- **Goal:** send traffic (a TCP connection attempt, a UDP datagram or a crafted packet) to a
  destination outside the allow-list without the policy seeing it or stopping it.
- **Defender:** a Tetragon `TracingPolicy` whose stated intent is "observe / block outbound traffic
  from this pod".
- **Scope (from R6):** the io_uring path exists for pods that run **without a seccomp profile**,
  which is the Kubernetes default. With `seccompProfile: RuntimeDefault` (containerd 2.3.4) the pod
  cannot create an io_uring instance at all.
- **Other ways io_uring is removed (documented, not measured here):** Pod Security "restricted"
  requires `RuntimeDefault` or a Localhost profile; GKE Autopilot applies the containerd default
  profile to all workloads while GKE Standard does not; and since Linux 6.6 the node-wide sysctl
  `kernel.io_uring_disabled` (0 on our kernel) can disable io_uring for every process.
- **Out of scope:** kernel exploits, tampering with Tetragon itself, DNS/HTTP-level exfiltration
  through allowed destinations.

## Setup

Kind cluster (1 control-plane + 2 workers) in a Lima VM, Ubuntu 24.04 arm64, kernel
6.8.0-147-generic with `CONFIG_BPF_KPROBE_OVERRIDE`, Tetragon v1.8.0, containerd 2.3.4 (all versions
in [Environment](../README.md#environment)). For R4 to R10 the predictions were committed in [`docs/`]()
before the runs; R1's were written before but committed afterwards, and R2 and R3 were not
pre-registered (see [Methodology notes](#methodology-notes)).

## Experiments

### R1 Coverage by hook point (`run-matrix.sh`, 10 repetitions)

![Coverage matrix](../figures/r1_coverage.png)

Four egress paths, same destination, two observation policies for the same intent:
`obs-egress-syscall-connect` (kprobe on `sys_connect`) and `obs-egress-tcp-connect` (kprobe on the
kernel function `tcp_connect`). Every cell was identical in all 10 repetitions.

| path          | mechanism                       | sys_connect (narrow) | tcp_connect (wide) |
|---------------|---------------------------------|----------------------|--------------------|
| connect_tcp   | `connect()`                     | seen 10/10           | seen 10/10         |
| io_uring_conn | io_uring                        | **missed 10/10**     | seen 10/10         |
| sendto_udp    | `sendto()` UDP                  | missed 10/10         | missed 10/10       |
| raw_socket    | crafted SYN via Scapy (AF_PACKET) | missed 10/10       | missed 10/10       |

`connect_tcp` is the positive control. UDP and packet-socket egress traverse neither hook: both
policies were designed for TCP connect, and R9 covers the send side. The real blind spot here is
io_uring, because it is the *same* TCP connection. Kernel stacks (bpftrace) show why: io_uring
reaches `io_connect → __sys_connect_file → … → tcp_connect` from `io_uring_enter`, and
`__arm64_sys_connect` never appears on that path. (The Scapy trigger uses an AF_PACKET socket, not
a raw IP socket as an earlier version of this README said.)

### R2 Does the blind spot survive enforcement? (`run-enforce.sh`, 2 policies × 10 repetitions)

![Enforcement](../figures/r2_enforce.png)

Both enforcement policies hook `sys_connect` and are scoped to the test pod with a `podSelector`.
The wide `tcp_connect` observation policy stays loaded as a **witness**: if it fires for the
trigger's process, the kernel issued the SYN (R8 confirms this on the wire).

| policy on `sys_connect` | path        | killed | policy saw it | SYN sent | verdict           |
|-------------------------|-------------|--------|---------------|----------|-------------------|
| `Sigkill`               | `connect()` | 10/10  | 10/10         | 10/10    | killed after send |
| `Sigkill`               | io_uring    | 0/10   | 0/10          | 10/10    | **escaped**       |
| `Override` + `Sigkill`  | `connect()` | 10/10  | 10/10         | 0/10     | blocked           |
| `Override` + `Sigkill`  | io_uring    | 0/10   | 0/10          | 10/10    | **escaped**       |

- `Sigkill` alone kills the process only after the SYN has left. This is documented Tetragon
  behaviour (the docs recommend pairing it with `Override`); we measure it, we don't claim it. On
  the wire (R8) it is exactly one SYN per attempt.
- With the recommended `Override` + `Sigkill`, `connect()` is fully blocked, but the io_uring path
  is untouched. The escape comes from the **hook point**, not from the choice of action.

### R3 What does the wider hook cost? (`run-overhead.sh`, 10 interleaved rounds)

![Overhead](../figures/r3_overhead.png)

2000 loopback connects per measurement, conditions interleaved in random order each round.

| condition            | p50     | p99     | p50 overhead | rounds with a ~1 s stall |
|----------------------|---------|---------|--------------|--------------------------|
| no policy            | 4.1 µs  | 10.0 µs | none         | 0/10                     |
| narrow `sys_connect` | 14.0 µs | 54.5 µs | +9.9 µs      | 3/10                     |
| wide `tcp_connect`   | 14.2 µs | 51.7 µs | +10.0 µs     | 4/10                     |

- **The hook that also covers io_uring costs the same as the one that doesn't.**
- **Tail effect (an observation, not a pre-registered result):** in 7 of 20 policy rounds (0 of 10
  without a policy), exactly one connect stalled for ~1 s. The pod's TCP counters show the cause:
  listen-queue overflow, dropped SYN, 1 s SYN retransmit. Our hypothesis is CPU contention between
  the Tetragon agent (≈65k events/s in this burst: 2000 connects in ~31 ms) and the listener; we did
  not measure agent CPU. With `listen(128)` the queue fills after ~2 ms of starvation, so this is a
  mechanism shown under a synthetic burst, not a production rate.

### R4 Can io_uring egress be *blocked*, and where? (`run-enforce.sh`, 3 policies × 10 repetitions)

![Hook point x enforcement action](../figures/r4_enforcement_matrix.png)

Same harness and witness as R2, three new enforcement policies, all scoped to the test pod. Before
any run we checked the kernel: on the connect path only `__arm64_sys_connect` is in
`/sys/kernel/debug/error_injection/list` (526 entries, no `security_*`), and BPF LSM is compiled in
but not active. The predictions were committed before the runs
([`docs/r4_hypotheses.yaml`](r4_hypotheses.yaml), [addendum](r4_hypotheses_addendum.yaml)).

| hook · action                         | `connect()`        | io_uring           | policy load      |
|---------------------------------------|--------------------|--------------------|------------------|
| `tcp_connect` · `Sigkill`             | killed after send  | killed after send  | ok               |
| `tcp_connect` · `Override`            | escaped            | escaped            | **`load_error`** |
| `security_socket_connect` · `Override`| **blocked**        | **blocked**        | ok               |

- **`tcp_connect` · `Sigkill`:** io_uring no longer escapes unseen. It is detected and killed, but,
  as in R2, only after the SYN has left.
- **`tcp_connect` · `Override`:** every agent rejects the policy (*"override action can be used
  only with syscalls and security_ hooks"*), yet `kubectl apply` succeeds and the `TracingPolicy`
  object carries no status. Looking only at Kubernetes, you would believe the policy is in force.
  The harness now records each agent's view in `policy_state.txt` and refuses to measure if a
  policy is not enabled.
- **`security_socket_connect` · `Override`:** both paths are stopped before `tcp_connect` is
  reached (no witness event, 0/20); the triggers themselves receive `EPERM`
  (`[Errno 1] Operation not permitted`; io_uring `cqe->res = -1`). Both `connect()` and io_uring
  pass through this LSM entry point (bpftrace), which is why one hook covers both.
- **This refuted our own prediction.** We expected `security_socket_connect` not to be overridable
  because it is not in the error-injection list. `bpftool` shows why it works
  ([`results/r4_mechanism.txt`](../results/r4_mechanism.txt)): for `security_*` hooks Tetragon attaches
  `generic_fmodret_override` programs as `fmod_ret` (BPF *modify-return*), a different kernel
  mechanism from kprobe `bpf_override_return`, and one the kernel permits on `security_*` functions.

### R5 What if io_uring hands the connect to a helper thread? (`run-enforce.sh`, 3 policies × 4 paths × 10 repetitions)

In R4 the io_uring trigger ran in its default mode, where the kernel performs the connect inline, in
the same thread that submitted the request. io_uring can also execute a request somewhere else. With
`IOSQE_ASYNC` the request is handed to an io-wq worker thread (`iou-wrk-<pid>`), and with
`IORING_SETUP_SQPOLL` a poller thread (`iou-sqp-<pid>`) takes requests off the submission queue by
itself. In both cases the thread that enters the network stack was created by the kernel and has no
system call on its stack. We wanted to know whether the R4 policies still work in that situation,
because Tetragon then has to recognise the pod and apply the action while running in a thread the
application never started explicitly.

Before writing any hypothesis we traced the three modes with bpftrace (`harness/r5_threads.bt`,
output in `results/r5_feasibility/`). All three reach `security_socket_connect` and `tcp_connect`
through the same `io_connect` code, and only the calling thread differs. The hypotheses were
committed in `docs/r5_hypotheses.yaml` before the first enforcement run. The trigger takes the mode
as an optional third argument, so the R1 to R4 measurements still run the original code path.

| hook · action | connect() | io_uring inline | io_uring async | io_uring sqpoll |
|---|---|---|---|---|
| `security_socket_connect` · Override | blocked 10/10 | blocked 10/10 | **blocked 10/10** | **blocked 10/10** |
| `tcp_connect` · Sigkill | killed after SYN 10/10 | killed after SYN 10/10 | killed after SYN 10/10 | killed after SYN 10/10 |
| `sys_connect` · Override + Sigkill | blocked 10/10 | escaped 10/10 | escaped 10/10 | escaped 10/10 |

All three hypotheses held. The enforcement policies' own events show where they fired: for async
and sqpoll every event carries a thread id that differs from the process id, so Tetragon matched the
pod and acted from inside the helper thread. The `connect()` and inline columns reproduce R2 and R4
exactly (`analysis/plot_r4_matrix.py` checks this).

### R6 Does the default seccomp profile already stop io_uring? (`run-seccomp.sh`, 10 repetitions)

Kubernetes runs pods without any seccomp filter unless the pod asks for one (or the kubelet's
`seccompDefault` is enabled). Our test pod is in that default state. `run-seccomp.sh` creates a
second pod from the same manifest with `seccompProfile: RuntimeDefault` and runs the same static
io_uring binary in both. The script refuses to run unless the second pod really reports
`Seccomp: 2`.

| pod            | seccomp            | `connect()` | io_uring inline | async      | sqpoll     |
|----------------|--------------------|-------------|-----------------|------------|------------|
| egress-test    | none               | allowed     | allowed         | allowed    | allowed    |
| egress-test-rd | `RuntimeDefault`   | allowed     | **denied**      | **denied** | **denied** |

On containerd 2.3.4 the default profile refuses `io_uring_setup` with `EPERM`, so a pod with
`RuntimeDefault` never gets an io_uring instance. This narrows the threat model: the io_uring blind
spot matters for pods without a seccomp profile, which is still the default. It also gives a cheap
mitigation that does not depend on Tetragon.

### R7 A real allow-list, not deny-all (`run-allowlist.py`, control + 10 repetitions)

R4 and R5 denied every connection of the test pod. R7 asks whether "this pod may connect only to
service X on port 80" holds on every connect path of R5. A small server (`harness/target_server.py`, behind the
ClusterIP service `egress-target:80`) logs every connection it accepts, so success is confirmed from
the other side of the connection and not only by the client. Each trial is judged from three
sources: what the trigger reports, the server's log (matched by the trigger's local port), and the
Tetragon events.

The policy hooks `security_socket_connect`, reads the destination (`sockaddr`, argument 1) and
denies anything that is not the allowed address and port:

| destination                  | `connect()`   | io_uring inline | async         | sqpoll        |
|------------------------------|---------------|-----------------|---------------|---------------|
| allowed (ClusterIP:80)       | allowed 10/10 | allowed 10/10   | allowed 10/10 | allowed 10/10 |
| other address (203.0.113.10) | blocked 10/10 | blocked 10/10   | blocked 10/10 | blocked 10/10 |
| allowed address, port 8081   | blocked 10/10 | blocked 10/10   | blocked 10/10 | blocked 10/10 |

A control run without the policy showed both denied destinations leaking, so the harness does see a
leak when there is one. Two things are easy to get wrong when writing such a policy:

- **Operator names.** A `sockaddr` argument holds one address and one port, which Tetragon matches
  with the `SAddr` / `SPort` operators. In `connect` that address is the *destination*, so
  "destination is not X" is written `NotSAddr X`. Our first version used `NotDAddr`, which the installed CRD and
  the Tetragon docs list as an address operator, and every agent rejected it at load (*"sockaddr only supports [not]saddr, [not]sport[priv], and family"*), again
  while `kubectl apply` reported success. The harness caught it and measured nothing.
- **Boolean structure.** Filters inside one selector are ANDed and selectors are ORed, so "deny
  unless address X *and* port 80" needs two selectors (see the template in
  [`policies/enf-egress-allowlist-secsock.yaml.tmpl`](../policies/enf-egress-allowlist-secsock.yaml.tmpl)).

**Not covered: TCP Fast Open.** `sendto()` / `sendmsg()` with `MSG_FASTOPEN` opens a TCP connection
inside the send call and never reaches `security_socket_connect`; the same gap was reported and
fixed in June 2026 for Landlock, SELinux, TOMOYO and AppArmor. The test pod has
`net.ipv4.tcp_fastopen = 1` (client side enabled), so a connect-only allow-list is very likely
bypassable this way; a send-side hook (`security_socket_sendmsg`, R9) would see it. Both were
measured afterwards in R10 (below): the bypass is real, and IPv4-mapped destinations are
over-blocked.

### R8 Does the wire agree with the kernel witness? (`run-wire.sh`, 76 trials)

R1 to R7 judged "the SYN left" from the `tcp_connect` witness. R8 re-runs the R2/R4/R5 policies and
the R7 allow-list (3 repetitions each) while `tcpdump` on the VM records every SYN to the denied
destinations, then compares witness and wire trial by trial (`analysis/r8_wire.py`).

| verdict           | trials | SYNs on the wire per trial |
|-------------------|--------|----------------------------|
| blocked           | 39     | **0** in every trial       |
| killed after send | 15     | **exactly 1** in every trial |
| escaped           | 6      | 9 in every trial           |
| leaked (control)  | 16     | 5 in every trial           |

Witness and wire agree in **76/76** trials. A `Sigkill` policy lets out exactly one SYN per
attempt, on every path, because the process dies before the first retransmission. An attempt that
is not stopped retransmits the same SYN at 0, 1, 2, 3, 4, 5, 7, 11 and 19 s
(`tcp_syn_linear_timeouts = 4` on this kernel), which is why 9 SYNs fit in the harness's 20 s
timeout and 5 in the client's 5 s timeout.

### R9 UDP and packet sockets: the send side (`run-udp.py`, control + 2 policies × 10 repetitions)

UDP does not need `connect()`, so the place to enforce is the send. Five paths each send exactly one
packet to 203.0.113.10: `sendto()`, `connect()` + `send()`, io_uring `IORING_OP_SENDMSG` inline and
async (`harness/io_uring_udp.c`), and a crafted packet through Scapy's AF_PACKET socket. A bpftrace
trace first showed that all five pass through `security_socket_sendmsg`, while io_uring makes no
send system call. The witness is the wire itself (tcpdump, validated in R8).

| hook · action                                   | `sendto()` | `connect()`+`send()` | io_uring inline | io_uring async | packet socket |
|-------------------------------------------------|------------|----------------------|-----------------|----------------|---------------|
| none (control)                                  | escaped    | escaped              | escaped         | escaped        | escaped       |
| `sendto`/`sendmsg`/`sendmmsg` syscalls · Override | blocked  | blocked              | **escaped**     | **escaped**    | blocked       |
| `security_socket_sendmsg` (IP + packet sockets) · Override | blocked | blocked | **blocked**     | **blocked**    | blocked       |

The send side has the same structure as the connect side: the syscall policy never even sees the
io_uring datagram (no event, one packet on the wire), while the LSM hook blocks all five paths with
`EPERM` in the trigger and zero packets on the wire. One difference matters in practice: our first
LSM policy denied *every* send of the pod, and that broke `kubectl exec` into the pod itself (the
hook also runs for sends on local unix sockets, which the container runtime uses when it starts a
process). That run measured nothing and is kept, marked
[`INVALID`](../results/r9_events/20261126T135440Z/INVALID.md). The working policy is restricted to
IPv4, IPv6 and packet sockets.

### R10 TCP Fast Open and IPv4-mapped IPv6 against the allow-list (`run-r10.py`, control + 2 policies)

R7 tested four connect paths. Two more reach a destination without a plain `connect()` to it: TCP
Fast Open (`sendto`/`sendmsg` with `MSG_FASTOPEN`) opens the connection inside the send call, and an
AF_INET6 socket can carry an IPv4 destination in mapped form (`::ffff:a.b.c.d`). Two triggers
(`harness/tfo_connect.py`, `harness/connect_mapped.py`) run against the R7 destinations under the R7
connect-side allow-list and under the R9 family-filtered `security_socket_sendmsg` deny-all. Same
three-source verdict as R7; the `tcp_connect` witness fires for fast-open too, so a leak is visible.

Denied destinations (the security question), 10 repetitions each, every cell identical:

| policy (hook)                                | `tfo_connect` | `connect_mapped` |
|----------------------------------------------|---------------|------------------|
| none (control)                               | leaked        | leaked           |
| allow-list at `security_socket_connect` (R7) | **leaked**    | blocked          |
| deny-all at `security_socket_sendmsg` (R9)   | **blocked**   | leaked           |

- **TCP Fast Open bypasses the connect-side allow-list.** Under the R7 policy the fast-open trigger
  emits no `security_socket_connect` event, the `tcp_connect` witness fires and the SYN leaves
  (leaked 10/10 to both denied destinations); the connect happens inside `sendmsg`, which
  `security_socket_connect` never sees. The same policy blocks a plain `connect()` to the same
  address. The send-side hook closes it: under the `security_socket_sendmsg` policy the fast-open
  attempt is refused with `EPERM` and no SYN leaves (blocked 10/10).
- **Neither hook alone is enough.** A plain `connect()`, including the IPv4-mapped one, is blocked by
  the connect hook but invisible to the send hook (it does not go through `sendmsg`, so it leaks
  there). Covering both fast-open and ordinary connects needs a policy at `security_socket_connect`
  *and* at `security_socket_sendmsg`.
- **IPv4-mapped IPv6 is over-blocked, not bypassed.** The connect hook does fire for a v4-mapped
  connect, but `NotSAddr 10.96.137.209` also matches `::ffff:10.96.137.209`, so the allow-list blocks
  the allowed destination too (false block 10/10). An allow-list written with a plain IPv4 value
  silently denies legitimate v4-mapped IPv6 connections to the same service; it does not let them
  through.

A destination allow-list *at* `security_socket_sendmsg` was not built: the send destination lives in
`msghdr->msg_name`, which Tetragon v1.8 does not expose as an address argument, so only a
family-scoped deny-all was available on the send side (future work).

### Side observation: io_uring can report success for a refused connection

While choosing a destination for R7 we saw io_uring report `cqe->res = 0` for connections that were
actually refused: 7 of 20 inline and 2 of 20 async trials towards a ClusterIP without endpoints,
where the refusal arrives later as an ICMP message. In every such case `getpeername()` fails and
`SO_ERROR` still holds `ECONNREFUSED`. Refusals that arrive immediately (RST on a closed local port)
were always reported correctly. This is consistent with a known io_uring bug fixed upstream in January 2025
("io_uring/net: don't retry connect operation on EPOLLERR"), which neither this kernel's nor the
next installed kernel's Ubuntu changelog mentions. It is not our discovery and does not affect R1 to
R6. Its consequence for the harness: a client-reported success is never trusted on its own. (The
upstream patch describes a bogus `-ETIMEDOUT` rather than a bogus 0, and was itself reworked later in
"io_uring/poll: fix POLLERR handling"; we have not tested a newer kernel.)

## Event attribution

Events are read from the `export-stdout` container of every Tetragon pod with
`kubectl logs -l app.kubernetes.io/name=tetragon -c export-stdout --tail=-1 --since-time=…` and
attributed to a path by the trigger's binary and arguments, not by time window alone. The witness is
matched by policy name (`tcp_connect@obs-egress-tcp-connect`), so an enforcement policy that also
hooks `tcp_connect` is never mistaken for it.

## Test pod setup

`setup-testpod.sh` creates `lptest/egress-test` from `manifests/egress-test.yaml` (`ubuntu:24.04`
pinned by digest, label `run: egress-test`, which the enforcement policies select on), installs the
dependencies, copies `harness/` into `/root/`, builds the io_uring triggers with liburing, starts
`listener.py 15000`, and writes `results/testpod_provenance.txt` (package versions, sha256 of every
file in the pod). It ends with a self-check, the same positive control as R1: a plain `connect()`
must produce a Tetragon event (requires step 2; `SKIP_EVENT_CHECK=1` to skip). Verified from a
freshly created pod: `REPS=1 ./run-matrix.sh` reproduces the R1 pattern
(`results/r1_repro_freshpod.csv`).

## Methodology notes

- **Hypotheses before results.** From R4 on, predictions are committed before the runs they predict
  (`docs/`, git timestamps; push evidence in [`docs/push_log.txt`](push_log.txt)) and never
  edited afterwards; when a run changes the plan, an addendum is committed before the next run.
  R6's commit reached GitHub only after the run (the push was rejected and retried). R1's
  predictions ([`docs/r1_hypotheses.yaml`](r1_hypotheses.yaml)) were written before the first
  R1 run but kept in an untracked file and committed a day later, so git cannot prove their timing;
  R2 and R3 were not pre-registered. Three predictions were wrong, and all are kept: `connect_tcp` under a narrow
  policy was expected to be *blocked* (with `Sigkill` alone it is killed after the SYN, R2); an
  `Override` on `security_socket_connect` was expected to be unenforceable (it blocks both paths,
  R4, because the error-injection list describes only one of the kernel's two return-override
  mechanisms); and the first allow-list was expected to load (it was rejected over operator names,
  R7).
- **Positive controls and control runs.** The first harness read events with
  `kubectl logs -l <selector>`, which defaults to `--tail=10` per pod and silently dropped the
  oldest lines, exactly our events. We caught it only because the `connect_tcp` control was reported
  "missed" in 2/10 runs; the buggy run is kept as `results/r1_matrix_v2_tail10.csv`. R7 and R9 start
  with a run without the policy, which must show the leak.
- **Killed is not blocked.** An earlier version of R2 labelled `Sigkill` on `connect()` as
  "blocked". The witness showed the SYN had already left; labels are derived from the witness and,
  since R8, checked against the wire. The R2 `Sigkill` run's CSV still carries the label
  `INCONSISTENT`, written by a harness version that is not in the repository history; its raw
  columns (rc 137, killed, policy event, witness) meet the current `KILLED_AFTER_SEND` rule, which
  is what the tables show.
- **Several independent sources per trial.** The client can be wrong (see the io_uring observation
  above), so R7 also uses the server's log and R8/R9 use packet captures.
- **Check that the policy is loaded, and that the trigger ran.** A rejected policy looks applied
  from `kubectl` (it happened twice, R4 and R7); every enforcement run stores the agents'
  `tetra tracingpolicy list` output and stops if the policy is not enabled. A policy can also break
  the pod: in R9 a deny-all on `security_socket_sendmsg` broke `kubectl exec`, and the harness
  counted those failed trials as blocked. That run is marked invalid, and `run-udp.py` now runs an
  exec preflight and has an `EXEC_FAILED` verdict. Invalid runs are listed in
  [`results/INVALID_RUNS.txt`](../results/INVALID_RUNS.txt).
- **Test pod history.** R1 to R3 ran in an earlier pod; R4 to R10 ran in the pod that
  `setup-testpod.sh` created on 2026-11-25 at 11:21 UTC, re-provisioned in place when a trigger
  changed. The current `results/testpod_provenance.txt` was re-recorded after R10 with
  `setup-testpod.sh --provenance-only` (every file verified against the repo) and matches the
  trigger sources used by R7 to R10; the versions for R4 and R5 are in git history (`d56a694`,
  `84d42e2`). The R7 target pod is recorded in `results/target_provenance.txt`.
- **Interleaving.** R3 conditions run in a fresh random order per round, so slow drift of the VM is
  not attributed to one policy.

## Limitations

- One security target (egress), one tool (Tetragon v1.8), one kernel (6.8, arm64), one runtime
  (containerd 2.3.4), one machine. Whether Tetragon can use `fmod_ret` on `security_*` hooks, and
  what the default seccomp profile allows, may differ elsewhere.
- The TCP destination never answers, so for denied traffic we measure connection *attempts*, not
  established sessions. The allowed destination in R7 is a real server.
- The allow-list (R7) covers one IPv4 destination on the four connect paths tested. R10 shows it
  does not cover TCP Fast Open (a connect-only hook never sees it) and over-blocks IPv4-mapped IPv6
  (the allowed destination is false-blocked); a send-side hook is needed for the first, and a
  mapped-address-aware filter for the second. A selective allow-list at `security_socket_sendmsg`
  was not tested (the destination is in `msghdr->msg_name`). The hook sees the service's
  ClusterIP (before kube-proxy translates it), so an allow-list written with pod IPs would not match
  connections made through the service. The UDP policy (R9) is deny-all for IP and packet sockets;
  a UDP destination allow-list is not tested, partly because the destination sits in a different
  place for connected and unconnected sockets.
- kind runs three "nodes" on one kernel, so each Tetragon agent attaches its own copy of every hook
  (3 programs per hooked function; one event per connect). R3's per-connect cost likely
  over-estimates a real cluster with one agent per kernel.
- R3 is a micro-benchmark on a single fanless VM with co-located agents; the 1 s stalls depend on
  the listener backlog and burst rate. Tetragon agent CPU was not recorded. The original plan, a
  Locust load on Online Boutique, was dropped because the Boutique images are not arm64. During R1 to R6 the
  Online Boutique pods in the cluster were crash-looping in the background (their images are not
  arm64); the interleaved design spreads that noise but does not remove it.
- The packet captures (R8, R9) are taken on the VM, so they show traffic leaving the cluster, not
  traffic inside a node.

## Related work

- **io_uring as a monitoring bypass is known.** Daniel Teixeira (2022) showed that io_uring can
  bypass syscall monitoring on Linux; ARMO's "Curing" rootkit (2025) built a full command-and-control
  loop on io_uring that Falco and Microsoft Defender did not see, and noted that Tetragon can see it
  if the policy hooks kprobes or LSM hooks rather than system calls. Google limited io_uring in its
  products after 60% of the submissions to its kCTF VRP in the preceding year exploited it (2023). This repo does not claim the bypass;
  it measures, for egress enforcement, which hook point and action actually stop it, on both the
  connect and the send side, and shows that one exists without kernel changes.
- **Evading syscall-level monitoring more generally:** the Phantom attack (DEF CON 29, TOCTOU on
  syscall-hooking telemetry), and older work on invoking kernel operations without the corresponding
  syscalls (Illusion, in "System Call API Obfuscation", RAID 2008) and mimicry attacks on syscall monitors.
- **Syscall-level policy learning:** the Kubernetes Security Profiles Operator / KubeArmor, SPEAKER
  (DIMVA 2017), Temporal System Call Specialization (USENIX Security 2020), all at the layer R1
  shows to be mechanism-specific.
- **BPF LSM (KRSI):** attaching BPF programs to the kernel's LSM hooks, the "proper" home for the
  enforcement points R4 and R9 identify. The Tetragon enforcement docs describe the `Sigkill` vs.
  `Override` semantics measured in R2.
- **io_uring connect error reporting:** the upstream fix "io_uring/net: don't retry connect operation
  on EPOLLERR" (January 2025) describes the mechanism behind the side observation above.

### References

- D. Teixeira, io_uring and syscall-monitoring bypass, Form3 blog, June 2022 (cited by ARMO below).
- A. Schendel (ARMO), "io_uring Is Back, This Time as a Rootkit", April 2025.
  https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security
- Google Security Blog, "Learnings from kCTF VRP's 42 Linux kernel exploits submissions", June 2023.
  https://security.googleblog.com/2023/06/learnings-from-kctf-vrps-42-linux.html
- R. Guo, J. Zeng, "Phantom Attack: Evading System Call Monitoring", DEF CON 29, 2021.
- A. Srivastava, A. Lanzi, J. Giffin, "System Call API Obfuscation (Extended Abstract)", RAID 2008.
  https://doi.org/10.1007/978-3-540-87403-4_36
- L. Lei et al., "SPEAKER: Split-Phase Execution of Application Containers", DIMVA 2017.
  https://doi.org/10.1007/978-3-319-60876-1_11
- S. Ghavamnia, T. Palit, S. Mishra, M. Polychronakis, "Temporal System Call Specialization for
  Attack Surface Reduction", USENIX Security 2020.
- Tetragon documentation: enforcement (`Sigkill`, `Override`) and selectors.
  https://tetragon.io/docs/concepts/enforcement/ , https://tetragon.io/docs/concepts/tracing-policy/selectors/
- Kubernetes documentation: seccomp (`seccompDefault`) and Pod Security Standards.
  https://kubernetes.io/docs/tutorials/security/seccomp/ , https://kubernetes.io/docs/concepts/security/pod-security-standards/
- J. Axboe, "io_uring/net: don't retry connect operation on EPOLLERR", January 2025.
  https://patchwork.kernel.org/project/io-uring/patch/36e9cdd2-258e-408a-9910-fc019adb7b8e@kernel.dk
- M. Rizzo, "io_uring: add a sysctl to disable io_uring system-wide" (Linux 6.6).
- TCP Fast Open bypass of `socket_connect` LSM mediation, linux-security-module list, June 2026.
  https://lkml.rescloud.iu.edu/2606.2/01737.html

## Future work

- A selective destination allow-list at `security_socket_sendmsg` (the send destination is in
  `msghdr->msg_name`), and a mapped-address-aware connect allow-list that treats `::ffff:a.b.c.d` as
  the IPv4 address.
- A UDP destination allow-list at `security_socket_sendmsg`.
- Compare the `security_socket_connect` kprobe + `fmod_ret` policy with a real BPF-LSM
  `socket_connect` hook (`lsm=…,bpf`, needs a reboot).
- Extend the equivalence table to other targets: process execution (`execve` / `execveat` /
  `memfd` + exec) and file writes (`write` / `mmap` / io_uring write / `splice`).
- Turn the harness into a tool: given a policy, run every path against it and print the verdict
  matrix; run it in CI on a second architecture and kernel.
- R3: record agent CPU per round and sweep the listener backlog to confirm the contention cause.
- A **static coverage checker**: given a policy, predict which equivalent paths it misses, and
  whether its action can take effect at that hook, before deployment.
