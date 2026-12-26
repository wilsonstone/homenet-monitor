# HomeNet Monitor 升级手册

## 1. 升级前务必备份

通过 Web 界面「系统设置 → 立即热备份」或命令行执行：

```bash
./scripts/backup.sh
```

备份文件默认保存在 `data/backups/homenet-backup-YYYYMMDD-HHMMSS.db`。

## 2. Docker Compose 升级

```bash
git pull
docker compose build
docker compose up -d
docker compose logs --tail=50
```

服务启动时会自动检查 `schema_migrations` 并执行增量 SQLite 迁移，现有探测目标与历史数据均保留在 `./data` 挂载卷中。

## 3. 单二进制升级

```bash
sudo systemctl stop homenet-monitor
cp homenet-monitor /opt/homenet-monitor/homenet-monitor
sudo setcap cap_net_raw+ep /opt/homenet-monitor/homenet-monitor
sudo systemctl start homenet-monitor
```

## 4. 回滚方法

如遇异常需回滚：
1. 停止当前服务。
2. 运行 `./scripts/restore.sh data/backups/<升级前备份文件>.db`。
3. 切回旧版本镜像或二进制并启动。
