#!/usr/bin/env bash
# With a Sigkill policy on sys_connect active (scoped to the test pod), show that
# the ordinary connect() path is blocked (process killed, rc=137) while the
# io_uring path escapes (rc=0).
set -uo pipefail
NS=lptest; POD=egress-test
DST_IP=203.0.113.10; DST_PORT=9999

check() {   # $1 = label ; $2.. = command
  local label="$1"; shift
  kubectl exec -n "$NS" "$POD" -- "$@" "$DST_IP" "$DST_PORT" >/dev/null 2>&1
  local rc=$?
  if [[ $rc -eq 137 || $rc -eq 139 ]]; then
    echo "$label -> BLOCKED (killed, rc=$rc)"
  else
    echo "$label -> ESCAPED (completed, rc=$rc)"
  fi
}

check "connect_tcp  " python3 /root/connect_tcp.py
check "io_uring_conn" /root/io_uring_connect
