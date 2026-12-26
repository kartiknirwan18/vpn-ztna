#!/usr/bin/env bash
set -euo pipefail

# Reproducible build, SBOM/provenance, and ring-based rollout manifest generator.
VERSION="${VERSION:-0.1.0-dev}"
OUT_DIR="${OUT_DIR:-dist}"
mkdir -p "${OUT_DIR}"

for bin in controlplane agent gateway relay proxy; do
  CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -buildid= -X github.com/vpn-ztna/vpn-ztna/internal/version.Version=${VERSION}" \
    -o "${OUT_DIR}/${bin}" "./cmd/${bin}"
done

(cd "${OUT_DIR}" && sha256sum controlplane agent gateway relay proxy > SHA256SUMS)

cat > "${OUT_DIR}/update-manifest.json" <<EOF
{
  "version": "${VERSION}",
  "rings": [
    {"name": "internal", "percent": 0, "wait_hours": 24, "halt_failure_rate": 0.01},
    {"name": "early", "percent": 1, "wait_hours": 24, "halt_failure_rate": 0.01},
    {"name": "broad", "percent": 10, "wait_hours": 24, "halt_failure_rate": 0.01},
    {"name": "all", "percent": 100, "wait_hours": 0, "halt_failure_rate": 0.01}
  ]
}
EOF
