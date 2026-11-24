#!/usr/bin/env bash
# Measure connect() latency under three policy conditions: none / narrow / wide.
# 3 repetitions each. Loopback listener on 127.0.0.1:15000 inside the pod.
set -uo pipefail
NS=lptest; POD=egress-test
N=2000; PORT=15000
NARROW=policies/obs-egress-syscall-connect.yaml
WIDE=policies/obs-egress-tcp-connect.yaml

clear_policies() {
  kubectl delete -f "$NARROW" >/dev/null 2>&1 || true
  kubectl delete -f "$WIDE"   >/dev/null 2>&1 || true
  sleep 8
}
bench() { kubectl exec -n "$NS" "$POD" -- python3 /root/connect_bench.py 127.0.0.1 "$PORT" "$N"; }

run_condition() {   # $1 = label
  echo "== $1 =="
  for r in 1 2 3; do printf "  rep%d: " "$r"; bench; done
}

echo ">> none";   clear_policies;                         run_condition none
echo ">> narrow"; clear_policies; kubectl apply -f "$NARROW" >/dev/null; sleep 8; run_condition narrow
echo ">> wide";   clear_policies; kubectl apply -f "$WIDE"   >/dev/null; sleep 8; run_condition wide

# restore observation (both)
clear_policies
kubectl apply -f "$NARROW" >/dev/null; kubectl apply -f "$WIDE" >/dev/null
echo ">> restored observation policies"
