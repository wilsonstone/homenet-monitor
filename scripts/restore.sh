#!/usr/bin/env bash
# SQLite 数据库恢复脚本（执行前请先停止 HomeNet Monitor 服务）
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "用法: $0 <备份文件路径.db>"
  exit 1
fi

BACKUP_FILE="$1"
DATA_DIR="${HOMENET_DATA_DIR:-./data}"
DB_FILE="${DATA_DIR}/homenet.db"

if [ ! -f "${BACKUP_FILE}" ]; then
  echo "[错误] 备份文件不存在: ${BACKUP_FILE}"
  exit 1
fi

mkdir -p "${DATA_DIR}"
if [ -f "${DB_FILE}" ]; then
  cp "${DB_FILE}" "${DB_FILE}.pre-restore.$(date +%Y%m%d-%H%M%S)"
fi
rm -f "${DB_FILE}-wal" "${DB_FILE}-shm"
cp "${BACKUP_FILE}" "${DB_FILE}"
echo "[成功] 已恢复数据库至 ${DB_FILE}，现在可以重新启动 HomeNet Monitor。"
