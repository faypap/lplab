#!/usr/bin/env bash
# Live view of exec/exit events for a namespace (default: boutique), from ALL nodes
NS="${1:-boutique}"
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout \
  -f --tail=-1 --max-log-requests 10 --since=1s --prefix=false \
| jq -r --unbuffered --arg ns "$NS" '
    (.process_exec.process // .process_exit.process) as $p
    | select($p != null and $p.pod.namespace == $ns)
    | "\(if .process_exec then "🚀 exec" else "💥 exit" end)  \($p.pod.name)  \($p.binary) \($p.arguments // "")"'
