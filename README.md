# HomeNet Monitor（家庭宽带网络质量监测平台）

面向家庭 Linux 服务器、软路由旁路设备与 NAS 的 7×24 小时专业级宽带网络质量监测平台。本地独立运行、断网可用、低 CPU/内存/磁盘占用、默认中文界面与 `Asia/Shanghai` 时区。

## 当前交付阶段：Phase 1 MVP (`v0.1.0-phase1`)

### 核心已实现功能
- **单二进制部署 + Docker Compose**：Go 后端内嵌 Vue 3 + TypeScript + Element Plus + ECharts 前端，零 CGO 依赖，原生支持 `linux/amd64` 与 `linux/arm64`。
- **安全与持久化**：默认仅监听 `127.0.0.1:8080`，首次启动交互式设置管理员密码（`bcrypt` 哈希）、AES-256-GCM 敏感配置加密、SQLite WAL 批量写入与断电安全恢复。
- **探测目标管理**：16 个专业网络运维分组、自动识别默认网关、候选目标可达性预检、默认模板一键导入、CSV 批量导入导出、支持指定源 IP 与 Linux 出口网卡。
- **ICMP 持续监测（SmokePing 风格）**：默认 10 秒周期 × 5 包（200ms 间隔），支持网关 1 秒级探测，记录最小/最大/平均/中位数/抖动/标准差/丢包率/连续丢包/解析 IP，窗口聚合严格基于全部原始 RTT 样本计算精确 P95/P99（严禁平均百分位数）。
- **TCP / DNS / HTTP(S) 全栈监测**：
  - TCP 建连耗时与错误分类（超时、`connection_refused`、`network_unreachable`、`reset` 等）
  - DNS 支持 UDP / TCP / DoT / DoH 与 A / AAAA 记录，完整记录 RCODE、TTL 与 IP 变化提示
  - HTTP/HTTPS 分阶段瀑布耗时（DNS / TCP / TLS / TTFB / Download）、TLS 证书剩余有效期与下载字节数限制
- **完整 IPv4 / IPv6 双栈支持**：单目标可配置 `auto` / `ipv4` / `ipv6`，总览与质量页支持 IPv4/IPv6 横向对比。
- **基础分层故障事件与可解释健康评分**：区分 L2 家庭网关故障、L3 WAN/运营商故障、L7 DNS 故障与单一目标不可达（严禁将单一站点不可达误报为宽带故障）；0-100 健康评分展示权重、公式与扣分明细，数据不足时不作正常计分。
- **数据自动聚合与清理 + 系统自监控 + 在线热备份**：1m/5m/1h/1d 自动聚合、可配置保留天数、进程 CPU/内存/磁盘/DB/调度延迟自监控与 SQLite `VACUUM INTO` 热备份。

## 快速开始

### 方式一：Docker Compose（推荐用于 Ubuntu / Debian Linux）

```bash
# 1. 部署前环境自检
./scripts/check-env.sh

# 2. 复制配置文件（默认仅监听 127.0.0.1:8080，如需局域网访问请修改 HOMENET_BIND_HOST）
cp .env.example .env

# 3. 构建并后台启动（非 privileged，仅按需授予 NET_RAW）
docker compose up -d --build
```

### 方式二：单二进制一键部署 / 离线包

```bash
# 本地编译并运行
./scripts/deploy.sh
./bin/homenet-monitor

# 构建 linux/amd64 与 linux/arm64 离线安装包
./scripts/build-offline.sh
```

打开浏览器访问 `http://127.0.0.1:8080`（或你配置的局域网 IP:8080），首次进入按提示设置管理员密码并导入默认监测模板即可开始采集。

## 文档索引

- 架构设计与数学公式：[ARCHITECTURE.md](ARCHITECTURE.md)
- 数据库设计与容量估算：[docs/DATABASE.md](docs/DATABASE.md)
- RESTful API 文档：[docs/API.md](docs/API.md)
- 部署手册：[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- 升级手册：[docs/UPGRADE.md](docs/UPGRADE.md)
- 故障排查手册：[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
- 四阶段路线图：[ROADMAP.md](ROADMAP.md)
- 开发进度与实测验收：[docs/PROGRESS.md](docs/PROGRESS.md)
- Agent 交接指南：[AGENTS.md](AGENTS.md)
