#!/usr/bin/env bash
set -euo pipefail

# Single-VM on-prem / air-gapped k3s installer for VPN + ZTNA.
BUNDLE_DIR="${1:-/opt/vpn-ztna-bundle}"
CHART_PATH="${BUNDLE_DIR}/vpn-ztna-0.1.0.tgz"

if [[ -f "${BUNDLE_DIR}/SHA256SUMS" ]]; then
  (cd "${BUNDLE_DIR}" && sha256sum -c SHA256SUMS)
fi

if ! command -v k3s >/dev/null 2>&1; then
  echo "k3s is required for single-VM installation" >&2
  exit 1
fi

kubectl create namespace access-system --dry-run=client -o yaml | kubectl apply -f -
kubectl create namespace access-edge --dry-run=client -o yaml | kubectl apply -f -
kubectl create namespace access-data --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install vpn-ztna "${CHART_PATH}" \
  --namespace access-system \
  --set deploymentModel=on-prem \
  --set controlplane.replicas=1 \
  --set relay.replicas=1 \
  --set proxy.replicas=1 \
  --wait
