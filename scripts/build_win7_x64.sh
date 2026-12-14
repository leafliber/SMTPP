#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
mkdir -p "${DIST_DIR}"

echo "==> Cross-compiling Windows Server 2008 (NT 6.0) / Server 2008 R2 / Windows 7 (NT 6.1) x64 single-file executable..."
docker buildx build \
  -f "${ROOT_DIR}/Dockerfile.win7" \
  --output "type=local,dest=${DIST_DIR}" \
  "${ROOT_DIR}"

echo ""
echo "==> Imported DLL Verification:"
grep -i "DLL Name:" "${DIST_DIR}/win7_pe_full.txt"
rm -f "${DIST_DIR}/win7_pe_full.txt"
echo ""
ls -lh "${DIST_DIR}/smtpp-server-win7-2008-x64.exe"
