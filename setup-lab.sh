#!/usr/bin/env bash
# =============================================================================
# setup-lab.sh: lab environment for lplab (kind + Tetragon; Online Boutique is optional)
#
# Run INSIDE the Ubuntu Server 24.04 LTS (arm64) VM, as a normal user with sudo:
#     chmod +x setup-lab.sh
#     ./setup-lab.sh                # kind (3 nodes) + Tetragon + Online Boutique
#     ./setup-lab.sh --with-cilium  # same, but Cilium CNI + Hubble (not used by lplab)
#
# Safe to re-run: every step checks whether it is already done.
# =============================================================================
set -euo pipefail

WITH_CILIUM=false
[[ "${1:-}" == "--with-cilium" ]] && WITH_CILIUM=true

CLUSTER_NAME="lplab"
LAB_DIR="$HOME/lplab"
BIN_DIR="/usr/local/bin"
ARCH="arm64"

log()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m    ✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m    ! %s\033[0m\n' "$*"; }
die()  { printf '\033[1;31m    ✗ %s\033[0m\n' "$*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# -----------------------------------------------------------------------------
# 0. Sanity checks
# -----------------------------------------------------------------------------
log "Checking the VM"
[[ "$(uname -m)" == "aarch64" ]] || warn "Expected aarch64, got $(uname -m). Set ARCH=amd64 at the top if you are on x86."
. /etc/os-release
[[ "${VERSION_ID:-}" == "24.04" ]] || warn "Tested on Ubuntu 24.04, you have ${PRETTY_NAME:-unknown}."
[[ -f /sys/kernel/btf/vmlinux ]] && ok "BTF present ($(uname -r))" || die "No /sys/kernel/btf/vmlinux — Tetragon needs a BTF-enabled kernel."
MEM_GB=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
(( MEM_GB >= 8 )) && ok "RAM: ${MEM_GB} GB" || warn "Only ${MEM_GB} GB RAM — 3-node cluster + Online Boutique wants ~10 GB."

# -----------------------------------------------------------------------------
# 1. Base packages
# -----------------------------------------------------------------------------
log "Installing base packages"
sudo apt-get update -qq
# Required packages: abort if any of these fail
sudo apt-get install -y -qq \
  ca-certificates curl git jq make unzip tar gnupg lsb-release \
  build-essential pkg-config tcpdump \
  python3 python3-venv python3-pip python3.12-venv >/dev/null \
  || die "Required packages failed to install (see apt output above)."
ok "Required packages"

# Optional eBPF tooling: install one by one so a missing package doesn't block the rest
for pkg in bpftrace bpftool linux-tools-common "linux-tools-$(uname -r)"; do
  sudo apt-get install -y -qq "$pkg" >/dev/null 2>&1 \
    && ok "$pkg" || warn "Optional package $pkg not available — skipping."
done

# -----------------------------------------------------------------------------
# 2. Docker (kind runs Kubernetes nodes as Docker containers)
# -----------------------------------------------------------------------------
log "Docker"
if ! have docker; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
fi
# If the docker group is not active in this shell yet, re-run the script inside it.
if ! docker info >/dev/null 2>&1; then
  if [[ -z "${LPLAB_REEXEC:-}" ]] && sudo docker info >/dev/null 2>&1; then
    warn "Re-running inside the 'docker' group (first run only)"
    exec sg docker -c "LPLAB_REEXEC=1 bash '$0' ${*:-}"
  fi
  die "Docker is not usable. Try: log out/in, then re-run."
fi
DOCKER="docker"
ok "Docker running"

# kind clusters with several nodes need higher inotify limits
sudo tee /etc/sysctl.d/99-kind.conf >/dev/null <<'EOF'
fs.inotify.max_user_watches = 524288
fs.inotify.max_user_instances = 512
EOF
sudo sysctl --system >/dev/null
ok "inotify limits raised"

# -----------------------------------------------------------------------------
# 3. CLI tools: kubectl, kind, helm, tetra (+ cilium/hubble)
# -----------------------------------------------------------------------------
install_from_tgz() {  # url  binary-name
  local tmp; tmp=$(mktemp -d)
  curl -fsSL "$1" -o "$tmp/pkg.tgz"
  tar -xzf "$tmp/pkg.tgz" -C "$tmp"
  sudo install -m 0755 "$(find "$tmp" -type f -name "$2" | head -n1)" "$BIN_DIR/$2"
  rm -rf "$tmp"
}

log "kubectl"
if ! have kubectl; then
  KVER=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
  curl -fsSLo /tmp/kubectl "https://dl.k8s.io/release/${KVER}/bin/linux/${ARCH}/kubectl"
  sudo install -m 0755 /tmp/kubectl "$BIN_DIR/kubectl"
fi
ok "kubectl $(kubectl version --client -o json | jq -r .clientVersion.gitVersion)"

log "kind"
if ! have kind; then
  curl -fsSLo /tmp/kind "https://github.com/kubernetes-sigs/kind/releases/latest/download/kind-linux-${ARCH}"
  sudo install -m 0755 /tmp/kind "$BIN_DIR/kind"
fi
ok "$(kind version)"

log "helm"
if ! have helm; then
  curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
fi
ok "helm $(helm version --short)"

log "tetra CLI"
if ! have tetra; then
  install_from_tgz "https://github.com/cilium/tetragon/releases/latest/download/tetra-linux-${ARCH}.tar.gz" tetra
fi
ok "tetra installed"

if $WITH_CILIUM; then
  log "cilium + hubble CLI"
  have cilium || install_from_tgz "https://github.com/cilium/cilium-cli/releases/latest/download/cilium-linux-${ARCH}.tar.gz" cilium
  have hubble || install_from_tgz "https://github.com/cilium/hubble/releases/latest/download/hubble-linux-${ARCH}.tar.gz" hubble
  ok "cilium / hubble CLI"
fi

# -----------------------------------------------------------------------------
# 4. Python environment for the analysis pipeline
# -----------------------------------------------------------------------------
log "Python environment ($LAB_DIR/.venv)"
mkdir -p "$LAB_DIR"/{data/raw,data/profiles,policies,analysis,results,manifests}
# remove a half-created venv from a previous failed run
if [[ -d "$LAB_DIR/.venv" && ! -x "$LAB_DIR/.venv/bin/pip" ]]; then
  rm -rf "$LAB_DIR/.venv"
fi
if [[ ! -d "$LAB_DIR/.venv" ]]; then
  python3 -m venv "$LAB_DIR/.venv"
fi
"$LAB_DIR/.venv/bin/pip" install -q --upgrade pip
"$LAB_DIR/.venv/bin/pip" install -q pandas pyyaml matplotlib jupyter kubernetes rich locust
ok "venv ready — activate with: source $LAB_DIR/.venv/bin/activate"

# -----------------------------------------------------------------------------
# 5. kind cluster (each node gets the host /proc mount Tetragon needs)
# -----------------------------------------------------------------------------
log "kind cluster '$CLUSTER_NAME'"
KIND_CFG="$LAB_DIR/manifests/kind-config.yaml"
{
  echo "apiVersion: kind.x-k8s.io/v1alpha4"
  echo "kind: Cluster"
  if $WITH_CILIUM; then
    echo "networking:"
    echo "  disableDefaultCNI: true"
    echo "  kubeProxyMode: none"
  fi
  echo "nodes:"
  for role in control-plane worker worker; do
    echo "  - role: $role"
    echo "    extraMounts:"
    echo "      - hostPath: /proc"
    echo "        containerPath: /procHost"
  done
} > "$KIND_CFG"

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  ok "Cluster already exists"
else
  # with Cilium the nodes stay NotReady until the CNI exists, so don't wait here
  if $WITH_CILIUM; then
    kind create cluster --name "$CLUSTER_NAME" --config "$KIND_CFG"
  else
    kind create cluster --name "$CLUSTER_NAME" --config "$KIND_CFG" --wait 180s
  fi
fi
kubectl cluster-info --context "kind-$CLUSTER_NAME" >/dev/null && ok "Cluster reachable"

helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
helm repo update >/dev/null

if $WITH_CILIUM; then
  log "Cilium CNI + Hubble"
  if ! helm status cilium -n kube-system >/dev/null 2>&1; then
    API_IP=$($DOCKER inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CLUSTER_NAME}-control-plane")
    helm install cilium cilium/cilium -n kube-system \
      --set kubeProxyReplacement=true \
      --set k8sServiceHost="$API_IP" --set k8sServicePort=6443 \
      --set hubble.relay.enabled=true --set hubble.ui.enabled=true
  fi
  cilium status --wait
  ok "Cilium + Hubble ready (try: cilium hubble port-forward & hubble observe)"
fi

# -----------------------------------------------------------------------------
# 6. Tetragon
# -----------------------------------------------------------------------------
log "Tetragon"
if ! helm status tetragon -n kube-system >/dev/null 2>&1; then
  helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system \
    --set tetragon.hostProcPath=/procHost
fi
kubectl rollout status -n kube-system ds/tetragon --timeout=300s
ok "Tetragon DaemonSet ready on $(kubectl get ds tetragon -n kube-system -o jsonpath='{.status.numberReady}') nodes"

# -----------------------------------------------------------------------------
# 7. Benchmark workload: Google Online Boutique (11 microservices + loadgenerator)
# -----------------------------------------------------------------------------
log "Online Boutique (namespace: boutique)"
kubectl create namespace boutique --dry-run=client -o yaml | kubectl apply -f - >/dev/null
OB_URL="https://raw.githubusercontent.com/GoogleCloudPlatform/microservices-demo/main/release/kubernetes-manifests.yaml"
curl -fsSL "$OB_URL" -o "$LAB_DIR/manifests/online-boutique.yaml"
kubectl apply -n boutique -f "$LAB_DIR/manifests/online-boutique.yaml" >/dev/null
if kubectl wait -n boutique --for=condition=Available deploy --all --timeout=600s >/dev/null 2>&1; then
  ok "All Online Boutique deployments available"
else
  warn "Some deployments are not ready yet. Check: kubectl get pods -n boutique"
  warn "If you see 'exec format error' or ImagePullBackOff, an image may lack an arm64 build."
fi

# -----------------------------------------------------------------------------
# 8. Helper scripts
# -----------------------------------------------------------------------------
log "Helper scripts in $LAB_DIR"
cat > "$LAB_DIR/collect-events.sh" <<'EOF'
#!/usr/bin/env bash
# Stream Tetragon JSON events from ALL nodes into data/raw/events-<timestamp>.jsonl
# Usage: ./collect-events.sh [duration-seconds]   (no argument = until Ctrl-C)
set -euo pipefail
cd "$(dirname "$0")"
OUT="data/raw/events-$(date +%Y%m%d-%H%M%S).jsonl"
echo "Writing to $OUT"
CMD=(kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout
     -f --tail=-1 --max-log-requests 10 --since=1s)
if [[ -n "${1:-}" ]]; then timeout "$1" "${CMD[@]}" > "$OUT" || true; else "${CMD[@]}" > "$OUT"; fi
echo "Done: $(wc -l < "$OUT") events"
EOF

cat > "$LAB_DIR/watch-events.sh" <<'EOF'
#!/usr/bin/env bash
# Live view of exec/exit events for a namespace (default: boutique), from ALL nodes
NS="${1:-boutique}"
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout \
  -f --tail=-1 --max-log-requests 10 --since=1s --prefix=false \
| jq -r --unbuffered --arg ns "$NS" '
    (.process_exec.process // .process_exit.process) as $p
    | select($p != null and $p.pod.namespace == $ns)
    | "\(if .process_exec then "🚀 exec" else "💥 exit" end)  \($p.pod.name)  \($p.binary) \($p.arguments // "")"'
EOF

cat > "$LAB_DIR/reset-boutique.sh" <<'EOF'
#!/usr/bin/env bash
# Redeploy Online Boutique from scratch (clean baseline between experiments)
set -euo pipefail
cd "$(dirname "$0")"
kubectl delete namespace boutique --wait=true
kubectl create namespace boutique
kubectl apply -n boutique -f manifests/online-boutique.yaml
kubectl wait -n boutique --for=condition=Available deploy --all --timeout=600s
EOF
chmod +x "$LAB_DIR"/*.sh
ok "collect-events.sh, watch-events.sh, reset-boutique.sh"

# -----------------------------------------------------------------------------
# 9. Smoke test: does Tetragon see process_exec events from the workload?
# -----------------------------------------------------------------------------
log "Smoke test"
"$LAB_DIR/collect-events.sh" 25 >/dev/null 2>&1 &
COLLECT_PID=$!
sleep 5
# short-lived test pod that runs a few commands → should produce process_exec events
kubectl run smoke-test -n boutique --image=busybox:1.36 --restart=Never --rm -i --quiet \
  -- sh -c 'uname -a; ls / >/dev/null; cat /etc/hostname' >/dev/null 2>&1 || true
wait "$COLLECT_PID" || true
LATEST=$(ls -t "$LAB_DIR"/data/raw/*.jsonl 2>/dev/null | head -n1 || true)
if [[ -n "$LATEST" ]] && grep -q '"process_exec"' "$LATEST"; then
  N=$(grep -c '"process_exec"' "$LATEST")
  ok "Captured $N process_exec events in 20s → $LATEST"
else
  warn "No process_exec events captured yet. Generate activity (e.g. kubectl exec into a pod) and re-run collect-events.sh."
fi

cat <<EOF

=============================================================================
 Lab ready.
   Project dir : $LAB_DIR
   Cluster     : kind-$CLUSTER_NAME (1 control-plane + 2 workers)
   Tetragon    : kube-system/ds/tetragon
   Workload    : namespace 'boutique' (loadgenerator already produces traffic)

 Next:
   source $LAB_DIR/.venv/bin/activate
   cd $LAB_DIR && ./watch-events.sh          # see events live
   ./collect-events.sh 3600                  # 1 hour of training data

 If 'docker' needs sudo: log out and back in (docker group).
=============================================================================
EOF
