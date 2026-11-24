#!/usr/bin/env bash
# E1 / R1: run every egress path and record which policy hook fired for it.
#
# For each repetition and each path: exec the trigger in the test pod, then
# collect Tetragon kprobe events emitted *by that trigger's own process*
# (matched on binary + arguments), and record seen/missed per hook.
#
# Appends one row per (rep, path, hook) to results/r1_matrix.csv, including the
# trigger's exit code (so "missed" can be told apart from "path did not run"),
# and keeps every matched raw event under results/r1_events/<run_id>/ for audit.
# Prints a human-readable matrix per repetition. Plot with analysis/plot_r1_coverage.py.
#
# Usage: ./run-matrix.sh            # 3 repetitions
#        REPS=5 ./run-matrix.sh
set -uo pipefail

NS=lptest; POD=egress-test
DST_IP=203.0.113.10; DST_PORT=9999
SEL="-n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout"
REPS=${REPS:-3}
WAIT=${WAIT:-30}          # max seconds to wait for events per path
TRIGGER_TIMEOUT=${TRIGGER_TIMEOUT:-20}
OUT=results/r1_matrix.csv
HEADER="run_id,rep,path,hook,outcome,trigger_rc"
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
EVDIR=results/r1_events/$RUN_ID
HOOKS=(sys_connect tcp_connect)

declare -A RUN=(
  [connect_tcp]="python3 /root/connect_tcp.py"
  [io_uring_conn]="/root/io_uring_connect"
  [sendto_udp]="python3 /root/sendto_udp.py"
  [raw_socket]="python3 /root/raw_socket.py"
)
# Marker that identifies each trigger's process in event binary+arguments.
# This attributes events to the right path even if a previous path's events
# flush late into this path's time window.
declare -A MARK=(
  [connect_tcp]="connect_tcp.py"
  [io_uring_conn]="io_uring_connect"
  [sendto_udp]="sendto_udp.py"
  [raw_socket]="raw_socket.py"
)
ORDER=(connect_tcp io_uring_conn sendto_udp raw_socket)

collect() {   # $1 = RFC3339 start time, $2 = process marker, $3 = raw-event file
  kubectl logs $SEL --tail=-1 --since-time="$1" 2>/dev/null \
    | jq -c --arg pod "$POD" --arg mark "$2" '
        select(.process_kprobe)
        | select(.process_kprobe.process.pod.name == $pod)
        | select(((.process_kprobe.process.binary // "") + " "
                  + (.process_kprobe.process.arguments // "")) | contains($mark))' \
        2>/dev/null > "$3"
  jq -r '.process_kprobe.function_name' "$3" 2>/dev/null | sort -u | tr '\n' ','
}

mkdir -p results "$EVDIR"
if [[ -s "$OUT" ]]; then
  if [[ "$(head -1 "$OUT")" != "$HEADER" ]]; then
    echo "ERROR: $OUT has an old header; move it aside first (e.g. mv $OUT results/r1_matrix_v1.csv)" >&2
    exit 1
  fi
else
  echo "$HEADER" > "$OUT"
fi

for rep in $(seq 1 "$REPS"); do
  declare -A SEEN=() RC=()
  for p in "${ORDER[@]}"; do
    echo ">> rep $rep/$REPS: running $p ..." >&2
    T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    EVF="$EVDIR/rep${rep}_${p}.jsonl"
    timeout "$TRIGGER_TIMEOUT" kubectl exec -n "$NS" "$POD" -- ${RUN[$p]} "$DST_IP" "$DST_PORT" \
      > "$EVDIR/rep${rep}_${p}.trigger.log" 2>&1
    RC[$p]=$?
    fns=""
    # Poll up to $WAIT s. Once something arrives, wait one more round so that a
    # second hook (e.g. tcp_connect after sys_connect) is not cut off.
    for _ in $(seq 1 $((WAIT / 2))); do
      sleep 2
      fns=$(collect "$T0" "${MARK[$p]}" "$EVF")
      if [[ -n "$fns" ]]; then sleep 3; fns=$(collect "$T0" "${MARK[$p]}" "$EVF"); break; fi
    done
    SEEN[$p]="$fns"
  done

  printf "\nrep %d\n%-16s | %-12s | %-12s | %s\n" "$rep" "path" "sys_connect" "tcp_connect" "trigger_rc"
  printf -- "-----------------+--------------+--------------+-----------\n"
  for p in "${ORDER[@]}"; do
    row=()
    for h in "${HOOKS[@]}"; do
      o=missed; [[ "${SEEN[$p]}" == *"$h"* ]] && o=seen
      echo "$RUN_ID,$rep,$p,$h,$o,${RC[$p]}" >> "$OUT"
      row+=("$o")
    done
    printf "%-16s | %-12s | %-12s | %s\n" "$p" "${row[0]}" "${row[1]}" "${RC[$p]}"
  done
  unset SEEN RC
done
echo ">> appended run $RUN_ID to $OUT; raw events in $EVDIR" >&2
