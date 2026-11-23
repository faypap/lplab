#!/usr/bin/env bash
# Redeploy Online Boutique from scratch (clean baseline between experiments)
set -euo pipefail
cd "$(dirname "$0")"
kubectl delete namespace boutique --wait=true
kubectl create namespace boutique
kubectl apply -n boutique -f manifests/online-boutique.yaml
kubectl wait -n boutique --for=condition=Available deploy --all --timeout=600s
