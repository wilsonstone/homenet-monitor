# HomeNet Monitor 故障排查手册

## 1. ICMP 探测全部提示「创建 ICMP 套接字失败」

- **原因**：Linux 非 root 进程既没有 `CAP_NET_RAW` 权限，且宿主机 `net.ipv4.ping_group_range` 未允许当前 GID 使用无特权 ICMP。
- **解决**：
  - Docker 模式：确保 `docker-compose.yml` 包含 `cap_add: [NET_RAW]`。
  - systemd/二进制模式：执行 `sudo setcap cap_net_raw+ep ./homenet-monitor`，或在宿主机启用 `sysctl -w net.ipv4.ping_group_range="0 2147483647"`。

## 2. 无法从局域网其他电脑访问 Web 界面

- **原因**：出于安全默认值，服务默认仅监听 `127.0.0.1:8080`。
- **解决**：编辑 `.env`，将 `HOMENET_BIND_HOST`（Docker）或 `HOMENET_LISTEN`（单二进制）显式改为宿主机局域网 IP（例如 `192.168.1.10`），并检查宿主机 `ufw` / `iptables` 是否放行该端口（仅限局域网网段）。

## 3. IPv6 目标全部不可达

- **原因**：宿主机或 Docker 桥接网络未分配公网 IPv6 路由。
- **排查**：
  1. 在宿主机运行 `./scripts/check-env.sh` 确认是否存在 IPv6 默认路由。
  2. Docker 默认 bridge 网络不含 IPv6，需要 IPv6 监测时建议使用 `network_mode: host` 或为 Docker 开启 IPv6 子网。
  3. 可运行 `./scripts/verify-ipv6.sh` 专项测试。

## 4. 忘记管理员密码

1. 停止服务。
2. 清空 `users` 表：
   ```bash
   sqlite3 data/homenet.db "DELETE FROM users;"
   ```
3. 重启服务并打开浏览器，系统将重新进入「首次初始化」页面让你设置新密码（历史监控数据和探测目标不会丢失）。

## 5. 数据库磁盘增长过快

- 检查「系统设置 → 数据保留策略」，适当缩短「高频原始数据」保留天数（默认 7 天），点击「立即执行聚合与清理」触发 `PRAGMA wal_checkpoint(TRUNCATE)`。
