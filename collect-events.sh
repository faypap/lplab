#!/usr/bin/env bash
# Stream Tetragon JSON events from ALL nodes into data/raw/events-<timestamp>.jsonl
# Usage: ./collect-events.sh [duration-seconds]   (no argument = until Ctrl-C)
set -euo pipefail
cd "$(dirname "$0")"
OUT="data/raw/events-$(date +%Y%m%d-%H%M%S).jsonl"
echo "Writing to $OUT"
CMD=(kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout
     -f --max-log-requests 10 --since=1s)
if [[ -n "${1:-}" ]]; then timeout "$1" "${CMD[@]}" > "$OUT" || true; else "${CMD[@]}" > "$OUT"; fi
echo "Done: $(wc -l < "$OUT") events"
