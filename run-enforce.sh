#!/usr/bin/env bash
# E2 / R2 (and R4): does the R1 blind spot become a real escape under active
# enforcement, and does moving the enforcement hook help?
#
# Applies an enforcement policy (test pod only; default
# enf-egress-syscall-connect = Sigkill), runs connect_tcp and io_uring_conn REPS
# times, and for each run records:
#   trigger_rc  exit code of the trigger (137/139 = killed by a signal)
#   enf_event   did the enforcement policy itself emit an event for this process?
#   witness     did the wide OBSERVATION policy (obs-egress-tcp-connect) see this
#               process issue a TCP connect, i.e. did a SYN actually leave?
#   outcome     BLOCKED            = no tcp_connect: the connection never left
#               KILLED_AFTER_SEND  = process killed, but tcp_connect seen (SYN left)
#               ESCAPED            = not killed and tcp_connect seen
#               NOT_RUN            = nothing seen, not killed (trigger problem)
#
# Appends to results/<EXP>_enforce_<policy>.csv; raw events in
# results/<EXP>_events/<policy>/<run_id>/, plus policy_state.txt (each agent's
# view of the policy right after loading it: did it load, or fail?).
# The enforcement policy is always removed on exit (also on Ctrl+C), so the
# cluster returns to observation-only state.
#
# Requires obs-egress-tcp-connect to be loaded (the witness).
# Usage: ./run-enforce.sh                                                   # R2, Sigkill only
#        ENF=policies/enf-egress-syscall-connect-override.yaml ./run-enforce.sh  # R2, Override+Sigkill
#        EXP=r4 ENF=policies/enf-egress-tcp-connect-sigkill.yaml ./run-enforce.sh   # R4-a
#        EXP=r4 ENF=policies/enf-egress-tcp-connect-override.yaml ./run-enforce.sh  # R4-a'
#        EXP=r5 PATHS="connect_tcp io_uring_conn io_uring_async io_uring_sqpoll" \
#          ENF=policies/enf-egress-secsock-override.yaml ./run-enforce.sh             # R5
#        REPS=5 ./run-enforce.sh
#
# Changes for R4 (R2 results are unaffected, see RESULTS.md):
#   - EXP selects the output prefix (default r2, so R2 paths are unchanged).
#   - The witness is matched by policy name (tcp_connect@obs-egress-tcp-connect),
#     not by function name alone: an R4 enforcement policy also hooks tcp_connect
#     and must not count as the witness. In all R2 raw events every tcp_connect
#     event comes from obs-egress-tcp-connect, so both rules agree there.
#   - Events of LSM-hook policies (process_lsm) are collected too, for R4-b.
#
# Changes for R5 (R2/R4 behaviour unchanged when PATHS is unset):
#   - PATHS selects the paths to run (default "connect_tcp io_uring_conn").
#   - io_uring_async / io_uring_sqpoll run the same trigger with an extra mode
#     argument (EXTRA); their MARK includes the mode so modes cannot be confused.
set -uo pipefail

NS=lptest; POD=egress-test
DST_IP=203.0.113.10; DST_PORT=9999
SEL="-n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout"
# NOTE: with a label selector, kubectl logs defaults to --tail=10 per pod, which
# silently drops our events. Always pass --tail=-1 (see RESULTS.md, R1 note).
REPS=${REPS:-10}
WAIT=${WAIT:-30}
TRIGGER_TIMEOUT=${TRIGGER_TIMEOUT:-20}
EXP=${EXP:-r2}
ENF=${ENF:-policies/enf-egress-syscall-connect.yaml}
ENF_NAME=$(awk '/^metadata:/{m=1} m && $1=="name:"{print $2; exit}' "$ENF")
[[ -n "$ENF_NAME" ]] || { echo "ERROR: cannot read metadata.name from $ENF" >&2; exit 1; }
WITNESS_NAME=obs-egress-tcp-connect
WITNESS_TAG="tcp_connect@$WITNESS_NAME"
OUT=results/${EXP}_enforce_${ENF_NAME}.csv
HEADER="run_id,rep,path,trigger_rc,killed,enf_event,witness_tcp_connect,outcome"
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
EVDIR=results/${EXP}_events/$ENF_NAME/$RUN_ID

declare -A RUN=(
  [connect_tcp]="python3 /root/connect_tcp.py"
  [io_uring_conn]="/root/io_uring_connect"
  [io_uring_async]="/root/io_uring_connect"
  [io_uring_sqpoll]="/root/io_uring_connect"
)
declare -A MARK=(
  [connect_tcp]="connect_tcp.py"
  [io_uring_conn]="io_uring_connect"
  [io_uring_async]="io_uring_connect $DST_IP $DST_PORT async"
  [io_uring_sqpoll]="io_uring_connect $DST_IP $DST_PORT sqpoll"
)
# R5: extra trigger arguments (io_uring mode); empty for the R1-R4 paths.
declare -A EXTRA=(
  [io_uring_async]="async"
  [io_uring_sqpoll]="sqpoll"
)
read -ra ORDER <<< "${PATHS:-connect_tcp io_uring_conn}"

# Emits "function_name@policy_name" for every kprobe/LSM event of the marked process.
collect() {   # $1 = RFC3339 start time, $2 = process marker, $3 = raw-event file
  kubectl logs $SEL --tail=-1 --since-time="$1" 2>/dev/null \
    | jq -c --arg pod "$POD" --arg mark "$2" '
        select(.process_kprobe or .process_lsm)
        | (.process_kprobe // .process_lsm) as $e
        | select($e.process.pod.name == $pod)
        | select((($e.process.binary // "") + " "
                  + ($e.process.arguments // "")) | contains($mark))' \
        2>/dev/null > "$3"
  jq -r '(.process_kprobe // .process_lsm) | "\(.function_name)@\(.policy_name // "?")"' "$3" 2>/dev/null \
    | sort -u | tr '\n' ','
}

# Each agent's view of the loaded policy + any agent log lines about it.
policy_state() {   # $1 = output file
  {
    echo "# policy_state for $ENF_NAME at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "## kubectl get tracingpolicy -o yaml (status)"
    kubectl get tracingpolicy "$ENF_NAME" -o yaml 2>&1 | sed -n '/^status:/,$p'
    for p in $(kubectl get pods -n kube-system -l app.kubernetes.io/name=tetragon -o name); do
      echo "## $p: tetra tracingpolicy list"
      kubectl exec -n kube-system "$p" -c tetragon -- tetra tracingpolicy list 2>&1
      echo "## $p: agent log lines mentioning the policy (last 60 s)"
      kubectl logs -n kube-system "$p" -c tetragon --since=60s 2>&1 \
        | grep -iE "$ENF_NAME|override|error|fail" | tail -20
    done
  } > "$1"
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
policy_state "$EVDIR/policy_state.txt"
echo ">> agents' policy state -> $EVDIR/policy_state.txt" >&2

# --- runs ----------------------------------------------------------------------
for rep in $(seq 1 "$REPS"); do
  printf "\n[%s] rep %d\n%-14s | %-4s | %-6s | %-9s | %-7s | %s\n" "$ENF_NAME" \
    "$rep" path rc killed enf_event witness outcome
  for p in "${ORDER[@]}"; do
    EVF="$EVDIR/rep${rep}_${p}.jsonl"
    T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    echo "$rep $p $(date +%s.%N)" >> "$EVDIR/trial_starts.txt"   # R8: trial start (epoch)
    timeout "$TRIGGER_TIMEOUT" kubectl exec -n "$NS" "$POD" -- ${RUN[$p]} "$DST_IP" "$DST_PORT" ${EXTRA[$p]:-} \
      > "$EVDIR/rep${rep}_${p}.trigger.log" 2>&1
    rc=$?
    killed=no; [[ $rc -eq 137 || $rc -eq 139 ]] && killed=yes

    # Wait for events. Stop early once both the enforcement event and the
    # witness have arrived; otherwise wait the full $WAIT seconds.
    ev=""
    for _ in $(seq 1 $((WAIT / 2))); do
      sleep 2
      ev=$(collect "$T0" "${MARK[$p]}" "$EVF")
      [[ "$ev" == *"@$ENF_NAME"* && "$ev" == *"$WITNESS_TAG"* ]] && break
    done
    # One last read so late events are not cut off.
    sleep 3; ev=$(collect "$T0" "${MARK[$p]}" "$EVF")

    enf=no;     [[ "$ev" == *"@$ENF_NAME"* ]] && enf=yes
    witness=no; [[ "$ev" == *"$WITNESS_TAG"* ]] && witness=yes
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
