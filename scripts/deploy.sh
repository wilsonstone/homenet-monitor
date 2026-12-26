#!/usr/bin/env bash
# HomeNet Monitor 单机一键部署脚本（优先 Docker Compose，自动降级支持本地二进制编译运行）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [ ! -f .env ]; then
  cp .env.example .env
  echo "[初始化] 已生成 .env 配置文件（默认仅监听 127.0.0.1:8080）。"
  echo "        如需局域网其他设备访问，请编辑 .env 修改 HOMENET_BIND_HOST。"
fi

mkdir -p data data/backups

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  echo "[部署模式] Docker Compose (docker compose)"
  docker compose up -d --build
  echo ""
  echo "[完成] HomeNet Monitor 已启动！"
  echo "访问地址: http://$(grep -E '^HOMENET_BIND_HOST=' .env | cut -d= -f2):${HOMENET_PORT:-8080}"
  exit 0
elif command -v docker-compose >/dev/null 2>&1; then
  echo "[部署模式] Docker Compose (docker-compose)"
  docker-compose up -d --build
  echo ""
  echo "[完成] HomeNet Monitor 已启动！"
  echo "访问地址: http://$(grep -E '^HOMENET_BIND_HOST=' .env | cut -d= -f2):${HOMENET_PORT:-8080}"
  exit 0
fi

echo "[部署模式] 单二进制本地构建与运行"
if ! command -v go >/dev/null 2>&1; then
  echo "[错误] 未检测到 Docker Compose 且未安装 Go，无法从源码构建。"
  exit 1
fi

if [ -d web ] && command -v npm >/dev/null 2>&1; then
  (cd web && npm install --no-audit --no-fund && npm run build)
fi

mkdir -p bin
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/homenet-monitor ./cmd/homenet
echo "[完成] 已构建单二进制: ${ROOT_DIR}/bin/homenet-monitor"
echo "运行命令: ./bin/homenet-monitor"
