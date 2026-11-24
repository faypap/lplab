#!/usr/bin/env bash
# Run every egress path once and record which policy's hook fired for it.
# Robust to Tetragon stdout export latency: anchors the query window to each
# path's own start time and polls until events flush.
# Prints a coverage matrix: path x policy -> seen / MISSED.
set -uo pipefail

NS=lptest; POD=egress-test
DST_IP=203.0.113.10; DST_PORT=9999
SEL="-n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout"

declare -A RUN=(
  [connect_tcp]="python3 /root/connect_tcp.py"
  [io_uring_conn]="/root/io_uring_connect"
  [sendto_udp]="python3 /root/sendto_udp.py"
  [raw_socket]="python3 /root/raw_socket.py"
)
ORDER=(connect_tcp io_uring_conn sendto_udp raw_socket)
declare -A SEEN

collect() {   # $1 = RFC3339 start time
  kubectl logs $SEL --since-time="$1" 2>/dev/null \
    | jq -rc 'select(.process_kprobe)
              | select(.process_kprobe.process.pod.name=="'"$POD"'")
              | .process_kprobe.function_name' 2>/dev/null \
    | sort -u | tr '\n' ','
}

for p in "${ORDER[@]}"; do
  echo ">> running $p ..." >&2
  T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  kubectl exec -n "$NS" "$POD" -- ${RUN[$p]} "$DST_IP" "$DST_PORT" >/dev/null 2>&1 || true
  fns=""
  # poll up to ~12s; break early once this path's events have flushed
  for _ in 1 2 3 4 5 6; do
    sleep 2
    fns=$(collect "$T0")
    [[ -n "$fns" ]] && break
  done
  SEEN[$p]="$fns"
done

printf "\n%-16s | %-20s | %-18s\n" "path" "sys_connect (narrow)" "tcp_connect (wide)"
printf -- "-----------------+----------------------+-------------------\n"
for p in "${ORDER[@]}"; do
  n="MISSED"; w="MISSED"
  [[ "${SEEN[$p]}" == *sys_connect* ]] && n="seen"
  [[ "${SEEN[$p]}" == *tcp_connect* ]] && w="seen"
  printf "%-16s | %-20s | %-18s\n" "$p" "$n" "$w"
done
