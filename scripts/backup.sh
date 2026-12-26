#!/usr/bin/env bash
# SQLite WAL 一致性热备份脚本
set -euo pipefail

DATA_DIR="${HOMENET_DATA_DIR:-./data}"
DB_FILE="${DATA_DIR}/homenet.db"
BACKUP_DIR="${HOMENET_BACKUP_DIR:-${DATA_DIR}/backups}"
TS=$(date +%Y%m%d-%H%M%S)
DEST="${BACKUP_DIR}/homenet-backup-${TS}.db"

if [ ! -f "${DB_FILE}" ]; then
  echo "[错误] 未找到数据库文件: ${DB_FILE}"
  exit 1
fi

mkdir -p "${BACKUP_DIR}"
if command -v sqlite3 >/dev/null 2>&1; then
  sqlite3 "${DB_FILE}" "VACUUM INTO '${DEST}';"
else
  echo "[提示] 未安装 sqlite3 CLI，改为复制快照（建议先停止服务或使用 Web 界面的在线热备份按钮）"
  cp "${DB_FILE}" "${DEST}"
fi

echo "[成功] 备份文件已保存: ${DEST} ($(du -h "${DEST}" | cut -f1))"
