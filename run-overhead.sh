#!/usr/bin/env bash
# E-OH / R3: per-connect latency under three policy conditions:
#   none   - no egress policy loaded (Tetragon agent still running)
#   narrow - obs-egress-syscall-connect (kprobe on sys_connect)
#   wide   - obs-egress-tcp-connect     (kprobe on tcp_connect)
#
# Conditions are INTERLEAVED in a fresh random order each round, so slow drift
# of the VM (thermal, background load) does not get attributed to one policy.
# Each measurement: harness/connect_bench.py, N loopback connects to the in-pod
# listener on 127.0.0.1:$PORT, after WARMUP unmeasured connects.
#
# Appends one row per (round, condition) to results/r3_overhead.csv.
# On exit (also Ctrl+C) both observation policies are re-applied.
#
# Usage: ./run-overhead.sh            # 5 rounds x 3 conditions
#        REPS=10 ./run-overhead.sh
#        REPS=3 N=2000 ./run-overhead.sh
set -uo pipefail
NS=lptest; POD=egress-test
REPS=${REPS:-5}; N=${N:-2000}; WARMUP=${WARMUP:-100}; PORT=${PORT:-15000}
SETTLE=${SETTLE:-10}   # seconds after applying/removing a policy
NARROW=policies/obs-egress-syscall-connect.yaml
WIDE=policies/obs-egress-tcp-connect.yaml
OUT=results/r3_overhead.csv
HEADER="run_id,round,order,condition,n,n_ok,n_err,total_s,mean_ms,p50_ms,p90_ms,p99_ms,max_ms,n_slow,d_syn_retrans,d_retrans_segs,d_listen_overflows,d_listen_drops"
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
CONDS=(none narrow wide)

restore() {
  kubectl apply -f "$NARROW" >/dev/null 2>&1
  kubectl apply -f "$WIDE"   >/dev/null 2>&1
  echo ">> restored observation policies (narrow + wide)" >&2
}
trap restore EXIT

set_condition() {   # $1 = none|narrow|wide
  kubectl delete -f "$NARROW" >/dev/null 2>&1 || true
  kubectl delete -f "$WIDE"   >/dev/null 2>&1 || true
  case "$1" in
    narrow) kubectl apply -f "$NARROW" >/dev/null ;;
    wide)   kubectl apply -f "$WIDE"   >/dev/null ;;
  esac
  sleep "$SETTLE"
}

bench() {   # prints one JSON line
  kubectl exec -n "$NS" "$POD" -- python3 /root/connect_bench.py 127.0.0.1 "$PORT" "$1" "$WARMUP"
}

# --- preconditions -----------------------------------------------------------
mkdir -p results
if [[ -s "$OUT" && "$(head -1 "$OUT")" != "$HEADER" ]]; then
  echo "ERROR: $OUT has a different header; move it aside first" >&2; exit 1
fi
[[ -s "$OUT" ]] || echo "$HEADER" > "$OUT"

# Ship the current benchmark into the pod, so the pod never runs a stale copy.
kubectl exec -i -n "$NS" "$POD" -- sh -c 'cat > /root/connect_bench.py' < harness/connect_bench.py \
  || { echo "ERROR: could not copy connect_bench.py into the pod" >&2; exit 1; }

# The listener must be up, otherwise every connect fails fast and we would be
# timing connection refusals instead of connects.
probe=$(bench 20)
if [[ "$(jq -r '.n_ok' <<<"$probe")" != "20" ]]; then
  echo "ERROR: listener on 127.0.0.1:$PORT not answering ($probe). Start harness/listener.py in the pod first." >&2
  exit 1
fi

# --- measurements --------------------------------------------------------------
for round in $(seq 1 "$REPS"); do
  mapfile -t order < <(printf '%s\n' "${CONDS[@]}" | shuf)
  echo ">> round $round/$REPS order: ${order[*]}" >&2
  i=0
  for c in "${order[@]}"; do
    i=$((i + 1))
    set_condition "$c"
    r=$(bench "$N")
    row=$(jq -r --arg id "$RUN_ID" --arg rd "$round" --arg o "$i" --arg c "$c" \
      '[$id,$rd,$o,$c,.n,.n_ok,.n_err,.total_s,.mean_ms,.p50_ms,.p90_ms,.p99_ms,
        .max_ms,.n_slow,.d_TCPSynRetrans,.d_RetransSegs,.d_ListenOverflows,.d_ListenDrops]
       | map(if . == null then "" else tostring end) | join(",")' \
      <<<"$r")
    echo "$row" >> "$OUT"
    printf "  %-6s %s\n" "$c" "$r"
    [[ "$(jq -r '.n_err' <<<"$r")" == "0" ]] || echo "  WARNING: $c had failed connects" >&2
  done
done
echo ">> appended run $RUN_ID to $OUT" >&2
