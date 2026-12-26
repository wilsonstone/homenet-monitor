# HomeNet Monitor 部署手册

## 1. 宿主机前置检查

在目标 Ubuntu / Debian Linux 服务器（x86_64 或 ARM64）上运行：

```bash
chmod +x scripts/*.sh
./scripts/check-env.sh
```

建议最低配置：1 vCPU、512 MB 内存、5 GB 可用磁盘（常规运行内存 < 100~300 MB，长期磁盘占用约 1.5~2 GB）。

## 2. Docker Compose 部署（推荐）

```bash
cp .env.example .env
# 若需局域网其他主机访问，请将 HOMENET_BIND_HOST 改为服务器局域网 IP（如 192.168.1.10）
nano .env
docker compose up -d --build
docker compose logs -f
```

### 安全与权限说明
- `docker-compose.yml` 严禁 `privileged: true`，采用 `cap_drop: [ALL]` + `cap_add: [NET_RAW]` + `no-new-privileges:true`。
- 默认仅绑定 `127.0.0.1:8080`，不向公网暴露。
- 若需监测局域网默认网关或启用 IPv6 探测，可在 Docker Compose 中按需切换为 `network_mode: host`（同时将 `HOMENET_LISTEN` 设为 `127.0.0.1:8080` 或局域网 IP:8080）。

## 3. Linux systemd 单二进制部署（适合极简小主机/旁路由）

```bash
# 使用 scripts/build-offline.sh 生成对应架构离线包，解压至 /opt/homenet-monitor
sudo mkdir -p /opt/homenet-monitor/data
sudo useradd -r -s /usr/sbin/nologin homenet || true
sudo chown -R homenet:homenet /opt/homenet-monitor
# 授予最小 ICMP 权限（避免以 root 运行）
sudo setcap cap_net_raw+ep /opt/homenet-monitor/homenet-monitor
```

创建 `/etc/systemd/system/homenet-monitor.service`：

```ini
[Unit]
Description=HomeNet Monitor - Home Broadband Network Quality Platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=homenet
Group=homenet
WorkingDirectory=/opt/homenet-monitor
Environment=TZ=Asia/Shanghai
Environment=HOMENET_LISTEN=127.0.0.1:8080
Environment=HOMENET_DATA_DIR=/opt/homenet-monitor/data
ExecStart=/opt/homenet-monitor/homenet-monitor
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

启用服务：
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now homenet-monitor
sudo systemctl status homenet-monitor
```

## 4. 首次初始化

访问 `http://<你的地址>:8080`：
1. 设置管理员密码（≥8位）。
2. 确认自动识别的默认网关，勾选“自动导入推荐默认探测目标模板”或进入「探测目标」页面先执行“可达性预检”后再导入。
