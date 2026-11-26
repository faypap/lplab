#!/usr/bin/env bash
# R8: packet-level witness. Runs tcpdump on the Lima VM (host netns of the kind node
# containers, -i any), capturing SYNs to the denied destinations, while re-running the
# R2/R4/R5 enforcement policies (run-enforce.sh, EXP=r8) and the R7 allow-list
# (run-allowlist.py --exp r8). Then analysis/r8_wire.py compares witness and wire per trial.
# tcpdump writes to /tmp first (Ubuntu's AppArmor profile may block writes under $HOME).
# Output: results/r8_wire/<run_id>/ (capture.pcap, capture.txt, manifest.txt, r8_wire.csv).
# Usage: ./run-wire.sh   (REPS and WAIT for run-enforce.sh default to 3 and 12)
set -uo pipefail
RID=$(date -u +%Y%m%dT%H%M%SZ); OUT=results/r8_wire/$RID; mkdir -p "$OUT"
TMP=/tmp/r8_capture_$RID.pcap
CIP=$(kubectl get svc -n lptest egress-target -o jsonpath='{.spec.clusterIP}')
[[ -n "$CIP" ]] || { echo "egress-target service missing (./setup-target.sh)"; exit 1; }
FILTER="tcp[tcpflags] & tcp-syn != 0 and (dst host 203.0.113.10 or (dst host $CIP and dst port 8081))"
command -v tcpdump >/dev/null || sudo apt-get install -y -qq tcpdump
sudo tcpdump -i any -nn -U -Z root -w "$TMP" "$FILTER" 2> "$OUT/tcpdump.log" &
sleep 3
pgrep -f "r8_capture_$RID" >/dev/null || { echo "tcpdump did not start:"; cat "$OUT/tcpdump.log"; exit 1; }
stop_capture() { sudo pkill -INT -f "r8_capture_$RID" 2>/dev/null; sleep 2; }
trap stop_capture EXIT
: > "$OUT/manifest.txt"
echo "# run $RID, ClusterIP $CIP, filter: $FILTER" > "$OUT/info.txt"

enf() {   # $1 = policy name, $2 = paths
  echo ">>> enforce $1 ($2)"
  EXP=r8 REPS=${REPS:-3} WAIT=${WAIT:-12} PATHS="$2" ENF="policies/$1.yaml" ./run-enforce.sh 2>&1 | tail -1
  local d; d=$(ls -dt results/r8_events/"$1"/*/ | head -1); echo "enforce $1 ${d%/}" >> "$OUT/manifest.txt"
}
allow() { # $1 = label, rest = run-allowlist.py args
  local label=$1; shift
  echo ">>> allowlist $label"
  python3 run-allowlist.py --exp r8 "$@" | tail -13
  local d; d=$(ls -dt results/r8_events/2*/ | head -1); echo "allowlist $label ${d%/}" >> "$OUT/manifest.txt"
}

enf enf-egress-syscall-connect          "connect_tcp io_uring_conn"
enf enf-egress-syscall-connect-override "connect_tcp io_uring_conn"
enf enf-egress-tcp-connect-sigkill      "connect_tcp io_uring_conn io_uring_async io_uring_sqpoll"
enf enf-egress-secsock-override         "connect_tcp io_uring_conn io_uring_async io_uring_sqpoll"
allow none --reps 2 --no-policy
allow enf-egress-allowlist-secsock --reps 3

sleep 3; stop_capture; trap - EXIT
sudo cp "$TMP" "$OUT/capture.pcap" && sudo chown "$(id -u):$(id -g)" "$OUT/capture.pcap" && sudo rm -f "$TMP"
tcpdump -r "$OUT/capture.pcap" -nn -tt > "$OUT/capture.txt" 2>/dev/null
echo ">>> analysis"
python3 analysis/r8_wire.py "$OUT"
echo ">> R8 run $RID in $OUT"
