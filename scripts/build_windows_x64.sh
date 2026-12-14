#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
mkdir -p "${DIST_DIR}"

echo "==> Cross-compiling standalone Windows 10 x64 single-file executable..."
docker buildx build \
  -f "${ROOT_DIR}/Dockerfile.windows" \
  --output "type=local,dest=${DIST_DIR}" \
  "${ROOT_DIR}"

echo ""
echo "==> PE Header & Imported Windows System DLL Verification:"
cat "${DIST_DIR}/windows_pe_report.txt"
echo ""
ls -lh "${DIST_DIR}/smtpp-server-windows-x64.exe"
