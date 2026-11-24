#!/usr/bin/env bash
# E2 / R2: does the R1 blind spot become a real escape under active enforcement?
#
# Applies an enforcement policy on sys_connect (test pod only; default
# enf-egress-syscall-connect = Sigkill), runs connect_tcp and io_uring_conn REPS
# times, and for each run records:
#   trigger_rc  exit code of the trigger (137/139 = killed by a signal)
#   enf_event   did the Sigkill policy itself emit an event for this process?
#   witness     did the wide observation hook (tcp_connect) see this process
#               issue a TCP connect, i.e. did a SYN actually leave?
#   outcome     BLOCKED            = no tcp_connect: the connection never left
#               KILLED_AFTER_SEND  = process killed, but tcp_connect seen (SYN left)
#               ESCAPED            = not killed and tcp_connect seen
#               NOT_RUN            = nothing seen, not killed (trigger problem)
#
# Appends to results/r2_enforce_<policy>.csv; raw events in results/r2_events/<policy>/<run_id>/.
# The enforcement policy is always removed on exit (also on Ctrl+C), so the
# cluster returns to observation-only state.
#
# Requires obs-egress-tcp-connect to be loaded (the witness).
# Usage: ./run-enforce.sh                                                   # Sigkill only
#        ENF=policies/enf-egress-syscall-connect-override.yaml ./run-enforce.sh  # Override+Sigkill
#        REPS=5 ./run-enforce.sh
set -uo pipefail

NS=lptest; POD=egress-test
DST_IP=203.0.113.10; DST_PORT=9999
SEL="-n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout"
# NOTE: with a label selector, kubectl logs defaults to --tail=10 per pod, which
# silently drops our events. Always pass --tail=-1 (see RESULTS.md, R1 note).
REPS=${REPS:-10}
WAIT=${WAIT:-30}
TRIGGER_TIMEOUT=${TRIGGER_TIMEOUT:-20}
ENF=${ENF:-policies/enf-egress-syscall-connect.yaml}
ENF_NAME=$(awk '/^metadata:/{m=1} m && $1=="name:"{print $2; exit}' "$ENF")
[[ -n "$ENF_NAME" ]] || { echo "ERROR: cannot read metadata.name from $ENF" >&2; exit 1; }
WITNESS_NAME=obs-egress-tcp-connect
OUT=results/r2_enforce_${ENF_NAME}.csv
HEADER="run_id,rep,path,trigger_rc,killed,enf_event,witness_tcp_connect,outcome"
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
EVDIR=results/r2_events/$ENF_NAME/$RUN_ID

declare -A RUN=(
  [connect_tcp]="python3 /root/connect_tcp.py"
  [io_uring_conn]="/root/io_uring_connect"
)
declare -A MARK=(
  [connect_tcp]="connect_tcp.py"
  [io_uring_conn]="io_uring_connect"
)
ORDER=(connect_tcp io_uring_conn)

# Emits "function_name@policy_name" for every kprobe event of the marked process.
collect() {   # $1 = RFC3339 start time, $2 = process marker, $3 = raw-event file
  kubectl logs $SEL --tail=-1 --since-time="$1" 2>/dev/null \
    | jq -c --arg pod "$POD" --arg mark "$2" '
        select(.process_kprobe)
        | select(.process_kprobe.process.pod.name == $pod)
        | select(((.process_kprobe.process.binary // "") + " "
                  + (.process_kprobe.process.arguments // "")) | contains($mark))' \
        2>/dev/null > "$3"
  jq -r '.process_kprobe | "\(.function_name)@\(.policy_name // "?")"' "$3" 2>/dev/null \
    | sort -u | tr '\n' ','
}

cleanup() {
  kubectl delete -f "$ENF" >/dev/null 2>&1 || true
  echo ">> removed $ENF_NAME (cluster back to observation-only)" >&2
}
trap cleanup EXIT

# --- preconditions -----------------------------------------------------------
if ! kubectl get tracingpolicy "$WITNESS_NAME" >/dev/null 2>&1; then
  echo "ERROR: witness policy $WITNESS_NAME is not loaded" >&2; exit 1
fi
mkdir -p results "$EVDIR"
if [[ -s "$OUT" && "$(head -1 "$OUT")" != "$HEADER" ]]; then
  echo "ERROR: $OUT has a different header; move it aside first" >&2; exit 1
fi
[[ -s "$OUT" ]] || echo "$HEADER" > "$OUT"

kubectl apply -f "$ENF" >/dev/null || { echo "ERROR: could not apply $ENF" >&2; exit 1; }
echo ">> applied $ENF_NAME; waiting for agents to load it ..." >&2
sleep 10

# --- runs ----------------------------------------------------------------------
for rep in $(seq 1 "$REPS"); do
  printf "\n[%s] rep %d\n%-14s | %-4s | %-6s | %-9s | %-7s | %s\n" "$ENF_NAME" \
    "$rep" path rc killed enf_event witness outcome
  for p in "${ORDER[@]}"; do
    EVF="$EVDIR/rep${rep}_${p}.jsonl"
    T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    timeout "$TRIGGER_TIMEOUT" kubectl exec -n "$NS" "$POD" -- ${RUN[$p]} "$DST_IP" "$DST_PORT" \
      > "$EVDIR/rep${rep}_${p}.trigger.log" 2>&1
    rc=$?
    killed=no; [[ $rc -eq 137 || $rc -eq 139 ]] && killed=yes

    # Wait for events. Stop early once both the enforcement event and the
    # witness have arrived; otherwise wait the full $WAIT seconds.
    ev=""
    for _ in $(seq 1 $((WAIT / 2))); do
      sleep 2
      ev=$(collect "$T0" "${MARK[$p]}" "$EVF")
      [[ "$ev" == *"@$ENF_NAME"* && "$ev" == *"tcp_connect@"* ]] && break
    done
    # One last read so late events are not cut off.
    sleep 3; ev=$(collect "$T0" "${MARK[$p]}" "$EVF")

    enf=no;     [[ "$ev" == *"@$ENF_NAME"* ]] && enf=yes
    witness=no; [[ "$ev" == *"tcp_connect@"* ]] && witness=yes
    if   [[ $witness == no && ( $killed == yes || $enf == yes ) ]]; then outcome=BLOCKED
    elif [[ $witness == yes && $killed == yes ]]; then outcome=KILLED_AFTER_SEND
    elif [[ $witness == yes && $killed == no  ]]; then outcome=ESCAPED
    else outcome=NOT_RUN
    fi

    echo "$RUN_ID,$rep,$p,$rc,$killed,$enf,$witness,$outcome" >> "$OUT"
    printf "%-14s | %-4s | %-6s | %-9s | %-7s | %s\n" "$p" "$rc" "$killed" "$enf" "$witness" "$outcome"
  done
done
echo ">> appended run $RUN_ID to $OUT; raw events in $EVDIR" >&2
