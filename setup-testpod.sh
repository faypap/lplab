#!/usr/bin/env bash
# Create and provision the test pod used by run-matrix.sh, run-enforce.sh and
# run-overhead.sh. Idempotent: safe to re-run on an existing pod.
#
#   ./setup-testpod.sh            # create/provision + self-check
#   SKIP_EVENT_CHECK=1 ./setup-testpod.sh   # skip the Tetragon event check
#   ./setup-testpod.sh --provenance-only   # verify pod == harness/, re-record provenance, change nothing
#
# Steps: apply manifest -> wait Ready -> install deps -> copy harness/ into /root
# -> build io_uring_connect -> start listener -> write provenance -> self-check.
# Run only when no experiment is running on the cluster.
set -euo pipefail
cd "$(dirname "$0")"

NS=lptest; POD=egress-test
MANIFEST=manifests/egress-test.yaml
PORT=15000
DST_IP=203.0.113.10; DST_PORT=9999          # TEST-NET-3, unresponsive by design
PROVENANCE=results/testpod_provenance.txt
FILES=(connect_tcp.py sendto_udp.py raw_socket.py io_uring_connect.c listener.py connect_bench.py io_uring_udp.c udp_connected.py tfo_connect.py connect_mapped.py)

say()  { printf '\033[1;34m[setup-testpod]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[setup-testpod] FAIL:\033[0m %s\n' "$*" >&2; exit 1; }
px()   { kubectl exec -n "$NS" "$POD" -- bash -c "$1"; }

for f in "${FILES[@]}"; do [ -f "harness/$f" ] || fail "missing harness/$f"; done

# Provenance: what exactly is in the pod (apt versions are not pinned).
# Hashes every file copied from harness/, every binary built from it, and any
# other file left in /root (e.g. the R6 static build).
BUILT=(io_uring_connect io_uring_udp)
write_provenance() {   # $1 = mode label
  local managed=" ${FILES[*]} ${BUILT[*]} "
  mkdir -p "$(dirname "$PROVENANCE")"
  {
    echo "# test pod provenance, written by setup-testpod.sh"
    echo "mode: $1"
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "pod_created: $(kubectl get pod -n "$NS" "$POD" -o jsonpath='{.metadata.creationTimestamp}')"
    echo "node: $(kubectl get pod -n "$NS" "$POD" -o jsonpath='{.spec.nodeName}')"
    echo "image_id: $(kubectl get pod -n "$NS" "$POD" -o jsonpath='{.status.containerStatuses[0].imageID}')"
    echo "kernel: $(px 'uname -r')  arch: $(px 'uname -m')"
    echo "## packages"
    px "dpkg-query -W -f='\${Package}=\${Version}\n' python3 python3-scapy liburing-dev gcc procps"
    echo "## /root sha256 (harness files and binaries built from them)"
    px 'cd /root && sha256sum '"${FILES[*]} ${BUILT[*]}"
    echo "## /root sha256 (other files, not managed by this script)"
    px "cd /root && for f in *; do case \"$managed\" in *\" \$f \"*) ;; *) [ -f \"\$f\" ] && sha256sum \"\$f\";; esac; done; true"
  } > "$PROVENANCE"
}

if [ "${1:-}" = "--provenance-only" ]; then
  phase=$(kubectl get pod -n "$NS" "$POD" -o jsonpath='{.status.phase}' 2>/dev/null || true)
  [ "$phase" = "Running" ] || fail "pod $NS/$POD is not Running (phase: ${phase:-none})"
  for f in "${FILES[@]}"; do
    want=$(sha256sum "harness/$f" | cut -d' ' -f1)
    got=$(px "sha256sum /root/$f 2>/dev/null" | cut -d' ' -f1 || true)
    [ "$want" = "$got" ] || fail "/root/$f in the pod differs from harness/$f (or is missing)"
  done
  for b in "${BUILT[@]}"; do px "test -x /root/$b" || fail "/root/$b missing in the pod"; done
  write_provenance "provenance-only (pod not re-provisioned; ${#FILES[@]} files verified against harness/)"
  say "provenance -> $PROVENANCE"
  exit 0
fi

# 1. Pod. restartPolicy=Never: a pod that has exited is not restarted, so recreate it.
phase=$(kubectl get pod -n "$NS" "$POD" -o jsonpath='{.status.phase}' 2>/dev/null || true)
if [[ "$phase" == "Succeeded" || "$phase" == "Failed" ]]; then
  say "pod is $phase -> recreating"
  kubectl delete pod -n "$NS" "$POD" --wait=true
fi
kubectl apply -f "$MANIFEST"
kubectl wait --for=condition=Ready "pod/$POD" -n "$NS" --timeout=180s

# 2. Dependencies (same package set as the original manual setup).
if px 'command -v gcc >/dev/null && command -v ps >/dev/null && [ -f /usr/include/liburing.h ] && python3 -c "import scapy" 2>/dev/null' 2>/dev/null; then
  say "deps already installed"
else
  say "installing deps (apt-get, ~1-2 min)"
  px 'export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq &&
      apt-get install -y -qq build-essential liburing-dev python3 python3-scapy procps >/dev/null'
fi

# 3. Copy triggers (repo is the source of truth; overwrite every time).
for f in "${FILES[@]}"; do
  kubectl exec -i -n "$NS" "$POD" -- sh -c "cat > /root/$f" < "harness/$f"
done
say "copied ${#FILES[@]} files to /root"

# 4. Build the io_uring trigger (build line from the header of io_uring_connect.c).
px 'cd /root && gcc -O2 -o io_uring_connect io_uring_connect.c -luring'
px 'cd /root && gcc -O2 -o io_uring_udp io_uring_udp.c -luring'   # R9
say "built /root/io_uring_connect and /root/io_uring_udp"

# 5. Listener for R3. A plain `nohup ... &` inside kubectl exec dies with the exec
#    session; `setsid -f` detaches it into its own session so it survives.
# Two separate execs: a pkill pattern inside the same `bash -c` that starts the
# listener would match (and kill) that bash itself.
px "pkill -f '^python3 /root/listener\\.py' || true"
px "setsid -f python3 /root/listener.py $PORT </dev/null >/dev/null 2>&1"
up=0
for _ in $(seq 1 10); do
  if px "python3 -c 'import socket,sys;s=socket.socket();sys.exit(s.connect_ex((\"127.0.0.1\",$PORT)))'"; then
    up=1; break
  fi
  sleep 1
done
[ "$up" = 1 ] || fail "listener not accepting on 127.0.0.1:$PORT"
say "listener UP on 127.0.0.1:$PORT"

# 6. Provenance (see write_provenance above).
write_provenance "full setup"
say "provenance -> $PROVENANCE"

# 7. Self-check.
#    7a. Every trigger is runnable (fast, no network needed).
px 'python3 -c "import scapy.all" && /root/io_uring_connect 2>/dev/null; [ $? -eq 2 ]' \
  || fail "trigger smoke test (scapy import / io_uring_connect usage) failed"
say "triggers runnable"

#    7b. Positive control, as in R1: a plain connect() must produce a Tetragon event.
#        Needs the obs-* policies to be loaded; skipped otherwise.
if [ "${SKIP_EVENT_CHECK:-0}" = 1 ]; then
  say "event check skipped (SKIP_EVENT_CHECK=1)"
elif ! kubectl get tracingpolicy obs-egress-tcp-connect >/dev/null 2>&1; then
  say "event check skipped: TracingPolicy obs-egress-tcp-connect not loaded"
else
  since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  sleep 1
  px "timeout 5 python3 /root/connect_tcp.py $DST_IP $DST_PORT >/dev/null 2>&1 || true"
  sleep 3   # let the export-stdout sidecar flush
  # --tail=-1 is required: with -l, kubectl logs defaults to --tail=10 per pod (see RESULTS.md, R1).
  n=$(kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout \
        --tail=-1 --since-time="$since" --prefix=false 2>/dev/null \
      | jq -c --arg pod "$POD" 'select(.process_kprobe.process.pod.name == $pod
                                       and (.process_kprobe.process.arguments // "" | test("connect_tcp")))' \
      | wc -l)
  [ "$n" -ge 1 ] || fail "positive control: no kprobe event for connect_tcp (got $n)"
  say "positive control OK ($n kprobe event(s) for connect_tcp)"
fi

say "DONE. Test pod ready for run-matrix.sh / run-enforce.sh / run-overhead.sh"
