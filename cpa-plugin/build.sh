#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/dist"
mkdir -p "${OUT_DIR}"

ARCH="$(uname -m)"
if [[ "${ARCH}" == "x86_64" || "${ARCH}" == "amd64" ]]; then
  export GOAMD64="v1"
  export CGO_CFLAGS="${CGO_CFLAGS:-} -march=x86-64"
elif [[ "${ARCH}" == "aarch64" || "${ARCH}" == "arm64" ]]; then
  export GOARM64="v8.0"
  export CGO_CFLAGS="${CGO_CFLAGS:-} -march=armv8-a"
fi

echo "[build] Compiling cpa-clean-login.so for ${ARCH} ..."
(
  cd "${SCRIPT_DIR}"
  CGO_ENABLED=1 go build -buildmode=c-shared -o "${OUT_DIR}/cpa-clean-login.so" .
)
echo "[build] Done: ${OUT_DIR}/cpa-clean-login.so"
