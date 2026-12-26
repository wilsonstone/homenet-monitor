#!/usr/bin/env bash
# 构建离线安装包（支持 linux/amd64 与 linux/arm64 纯静态单二进制，零 CGO，内嵌完整前端）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

VERSION="${1:-0.1.0-phase1}"
OUT_DIR="${ROOT_DIR}/dist"
mkdir -p "${OUT_DIR}"

echo "[1/3] 构建前端静态产物..."
(cd web && npm install --no-audit --no-fund && npm run build)

for ARCH in amd64 arm64; do
  echo "[2/3] 交叉编译 linux/${ARCH}..."
  PKG_DIR="${OUT_DIR}/homenet-monitor-${VERSION}-linux-${ARCH}"
  rm -rf "${PKG_DIR}"
  mkdir -p "${PKG_DIR}/scripts"
  CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" \
    go build -trimpath -ldflags="-s -w" -o "${PKG_DIR}/homenet-monitor" ./cmd/homenet
  cp .env.example README.md "${PKG_DIR}/"
  cp scripts/check-env.sh scripts/backup.sh scripts/restore.sh "${PKG_DIR}/scripts/"
  tar -czf "${OUT_DIR}/homenet-monitor-${VERSION}-linux-${ARCH}.tar.gz" -C "${OUT_DIR}" "homenet-monitor-${VERSION}-linux-${ARCH}"
  rm -rf "${PKG_DIR}"
done

echo "[3/3] 离线包构建完成："
ls -lh "${OUT_DIR}"/*.tar.gz
