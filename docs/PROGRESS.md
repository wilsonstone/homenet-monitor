# HomeNet Monitor 开发进度与实测验收记录

> 最后更新：2026-12-26（Phase 3 `v0.3.0-phase3` 验收闭环完成）

## 1. 开发环境检查结果

- **操作系统 / 架构**：macOS 26.5 (`Darwin 25.5.0`, `arm64` / Apple Silicon)
- **硬件资源**：8 核 CPU / 16 GB 内存 / 321 GB 可用磁盘
- **工具链**：Go `1.26.5`、Node.js `v26.3.0`、npm `11.16.0`、Docker `29.6.2`、`docker-compose` `5.3.1`、Google Chrome (headless CDP 验收)
- **网络环境**：物理网卡 `en0` (`192.168.50.5/24`，物理默认网关 `192.168.50.1`)、存在 `utun4` 隧道出口；IPv4 ICMP 正常，无公网 IPv6 默认路由（本机 `[::1]` IPv6 回环正常）。
- **部署目标差异处理**：生产环境面向 Ubuntu/Debian Linux (`x86_64`/`ARM64`)，已提供 Linux 环境自检脚本 `scripts/check-env.sh`、离线多架构构建脚本 `scripts/build-offline.sh` 与公网 IPv6 专项验收脚本 `scripts/verify-ipv6.sh`，并实测零 CGO 交叉编译 `linux/amd64` (15 MB) 与 `linux/arm64` (14 MB) 通过。

## 2. 第一阶段 MVP 完成清单

| 序号 | 模块 | 状态 | 关键实现文件 |
| --- | --- | --- | --- |
| 1 | 项目基础框架与单二进制嵌入 | ✅ 已完成 | `cmd/homenet/main.go`, `internal/api/`, `web/embed.go` |
| 2 | Docker / Docker Compose 与离线脚本 | ✅ 已完成 | `Dockerfile`, `docker-compose.yml`, `.env.example`, `scripts/*.sh` |
| 3 | SQLite WAL 存储与独立 DAL | ✅ 已完成 | `internal/store/store.go`, `internal/store/batcher.go`, `internal/store/sqlite/` |
| 4 | 用户初始化与登录鉴权 + 加密 | ✅ 已完成 | `internal/auth/auth.go`, `internal/crypto/cipher.go` |
| 5 | 探测目标管理（16分组/模板/CSV） | ✅ 已完成 | `internal/api/handlers_targets.go`, `internal/bootstrap/network.go`, `web/src/views/TargetsView.vue` |
| 6 | ICMP 持续监测（SmokePing/1s网关） | ✅ 已完成 | `internal/probe/icmp.go`, `internal/probe/stats.go` |
| 7 | TCP 端口探测与错误分类 | ✅ 已完成 | `internal/probe/tcp.go` |
| 8 | DNS 质量监测（UDP/TCP/DoT/DoH, A/AAAA） | ✅ 已完成 | `internal/probe/dns.go`, `web/src/views/DnsView.vue` |
| 9 | HTTP/HTTPS 分阶段瀑布监测 | ✅ 已完成 | `internal/probe/http.go`, `web/src/views/HttpView.vue` |
| 10 | 实时网络总览与可解释健康评分 | ✅ 已完成 | `internal/health/scorer.go`, `web/src/views/OverviewView.vue` |
| 11 | SmokePing 风格历史分布图表 | ✅ 已完成 | `web/src/components/SmokePingChart.vue`, `web/src/views/QualityView.vue` |
| 12 | 基础分层故障事件引擎 | ✅ 已完成 | `internal/events/engine.go`, `web/src/views/IncidentsView.vue` |
| 13 | 多级聚合（1m/5m/1h/1d）与自动清理 | ✅ 已完成 | `internal/retention/manager.go` |
| 14 | IPv4/IPv6 双栈支持 | ✅ 已完成 | `internal/probe/*.go`, `scripts/verify-ipv6.sh` |
| 15 | 探针自监控与在线热备份 | ✅ 已完成 | `internal/sysmon/monitor.go`, `web/src/views/SettingsView.vue` |

## 3. 实测验收结果（全部基于真实代码与真实网络探测）

1. **后端自动化测试（竞态检测 `go test -race -v ./...`）**：全部通过（`internal/api`, `internal/events`, `internal/health`, `internal/probe`, `internal/store/sqlite` 均 PASS，0 数据竞争）。
   - 验证了抖动公式、窗口精确 P95/P99（合并原始样本而非平均百分位）、命令注入拦截（返回 400）、单一目标不可达不误报宽带故障、缺失样本不计为满分、SQLite 持久化/清理/热备份。
2. **前端 TypeScript 与生产构建（`vue-tsc --noEmit && vite build`）**：0 类型错误，构建耗时 4.58s；嵌入后单二进制 `bin/homenet-monitor` 约 20 MB（`linux/amd64` 精简构建 15 MB、`linux/arm64` 14 MB）。
3. **真实服务与 API 闭环测试（20 个默认目标实测）**：
   - 16 秒内真实采集：ICMP 20 周期、TCP 2 次、DNS 4 次（UDP/DoH/DoT）、HTTP/HTTPS 3 次（含真实 TLS 证书剩余天数）。
   - 总览 API 查询响应耗时实测：**5.3 ms**（目标 < 2000 ms）。
   - 进程自监控实测：**CPU 0%、内存 8.02 MB、Goroutines 5、DB 0.34 MB**（远低于 300 MB / 5% CPU 目标）。
   - 异常输入与错误分类：非法注入返回 `400`，本机关闭端口返回 `connection_refused`，无效域名返回 `network_error`，未鉴权访问返回 `401`。
   - SQLite 在线热备份（`VACUUM INTO`）与 CSV 报告导出实测通过。
4. **真实浏览器验证（Headless Google Chrome CDP 1440×900）**：
   - 登录态 Cookie 鉴权通过，依次验证 `/overview`、`/quality`、`/targets`、`/dns`、`/http`、`/incidents`、`/settings` 全部 7 个核心页面。
   - ECharts Canvas 实际渲染确认：总览页 2 个图表、网络质量 SmokePing 页 1 个图表、DNS 页 1 个图表、HTTP 瀑布页 1 个图表，**0 Console Error、0 未捕获 JS 异常**，且已通过截图人工复核布局与坐标轴。
5. **优雅关闭与重启持久化验证**：
   - 修复了存在活跃 SSE 连接时 `SIGTERM` 等待超时的问题（`SSEHub.Close()` 立即释放长连接）。
   - 发送 `SIGTERM` 停止并重启后，原有管理员账户、20 个探测目标及已采集历史数据（46 条 ICMP 周期记录）全部完整持久化。
6. **Docker Compose 配置验证**：`docker-compose config -q` 语法校验通过。
7. **多轮严格 Code Review 与安全加固（5 轮审查，连续 2 轮零新增严重问题）**：
   - Round 1（10 项修复 + 回归测试）：修复重启当日 `event_code` 唯一键冲突与停用目标孤立事件、ICMP `select` 内 `break` 误跳与取消时发包计数失真、24h/7d/30d 长周期查询自动切换 `metrics_rollup` 与最新优先截断、DoH 连接泄漏与 DNS 强制 `udp4/udp6`、HTTP 重定向阶段耗时累加、登录防爆破限流 (429) 与改密立即失效旧 Token (`pwd_ver`)、CSV 公式注入中和、SQLite 读写连接池分离 (`writeDB=1 / readDB=4`)、自监控实时快照、前端 SSE 实时刷新与三大运营商对比面板及 SEO/Favicon。
   - Round 2（5 项修复 + 回归测试）：修复改密后 `/auth/status` 未校验 `pwd_ver` 可能引发的重定向循环、初始化后向未鉴权方隐藏默认网关/网卡信息、`Scheduler`/`BatchWriter`/`Retention`/`SysMon` 幂等 `Stop()` (`sync.Once`)、全量读查询统一走 WAL `readDB`、CSV 批量导入与事件查询上限保护。
   - Round 3（2 项修复）：`Dockerfile` 非 root 用户增加 `setcap cap_net_raw+ep` + `docker-compose.yml` 增加 `net.ipv4.ping_group_range`、`SmokePingChart.vue` ECharts Tooltip HTML 转义消除 XSS 风险。
   - Round 4 & Round 5（连续两轮零新增严重问题）：通过 `gofmt` 全量规范化、`go vet`、敏感日志审计、SQL 拼接审计、前端零 `Math.random`/Mock 审计及非缓存 `go test -race -count=1 ./...` 全量绿灯验证。

## 4. 第二阶段完成清单与实测结果（`v0.2.0-phase2` ✅）

| 模块 | 状态 | 关键文件与验收结果 |
| --- | --- | --- |
| SQLite Schema v2 兼容迁移 | ✅ 已完成 | `migrations_v2.sql`, `sqlite_p2.go`（零停机兼容 Phase 1 存量库） |
| MTR / Traceroute 与路径分析 | ✅ 已完成 | `probe/mtr.go`, `probe/asn_offline.go`, `RoutingView.vue`（IPv4/IPv6, ICMP/UDP/TCP, 中间跳限速防误判与历史 Diff） |
| 12 场景 L1–L7 规则诊断引擎 | ✅ 已完成 | `events/engine.go`, `events/engine_test.go`（含晚高峰拥塞、路由变化与 L1 探针自身异常降权） |
| 故障现场自动取证与多格式导出 | ✅ 已完成 | `forensics/collector.go`, `forensics/export.go`（前/中/后15分钟、默认脱敏、HTML/PDF/CSV 一键导出） |
| GitHub 风格日历质量热力图 | ✅ 已完成 | `HeatmapCalendar.vue`, `/api/v1/metrics/heatmap`（14/30天 × 24小时，晚高峰统计与点击查明细） |
| 多渠道告警与断网暂存补发 | ✅ 已完成 | `notify/senders.go`, `notify/manager.go`, `AlertsView.vue`（Telegram/企微/Server酱/Bark/Email/Webhook + 断网补发队列 + 外部心跳） |
| 全量测试与 Chrome 验收 | ✅ 已通过 | 8 个 Go 包 `go test -race -count=1` 全绿；Headless Chrome 全部 9 页面 0 Console Error / 0 JS 异常；重启持久化通过 |
| Web 监控大屏深度视觉重设计 | ✅ 已完成 | Precision Telemetry 深/浅双主题令牌、分组导航与 SVG 标识、一体化 7 格遥测条、SVG 圆环健康评分与无障碍热力图；完成 1440×900 深/浅色与 390×844 移动端零溢出多轮截图复核 |
| 免登录公开只读网络总览 | ✅ 已完成 | 新增 `/api/v1/public/overview` 聚合脱敏接口（零内网 IP/目标/凭据泄露），未登录访问 `/` 直接展示当前网络状态、基础 KPI 及健康评分 6 维度拆解；保护路由自动跳转 `/login?redirect=...` |

## 5. 第三阶段完成清单与实测结果（`v0.3.0-phase3` ✅）

| 模块 | 状态 | 关键文件与验收结果 |
| --- | --- | --- |
| SQLite Schema v3 兼容迁移 | ✅ 已完成 | `migrations_v3.sql`, `sqlite_p3.go`（兼容存量库，新增测速/SNMP/公网IP/报告表与 SNMP 过期自动清理） |
| 宽带测速与 Bufferbloat 引擎 | ✅ 已完成 | `speedtest/manager.go`, `SpeedtestView.vue`（HTTP/Speedtest CLI/iperf3、4 阶段 Bufferbloat A+~F、SQM 建议、每日预算、`load_test_tag` 防误报、自动测速默认关闭） |
| SNMP 设备监测与 OpenWrt 适配 | ✅ 已完成 | `snmp/collector.go`, `snmp/counter.go`, `DevicesView.vue`（v2c/v3、64 位计数器、重启/回绕/清零/索引与速率变更处理、AES-256-GCM 加密与首页 WAN 速率联动） |
| 公网 IP 与疑似 CGNAT 检测 | ✅ 已完成 | `publicip/monitor.go`, `DevicesView.vue`（IPv4/IPv6、离线 ASN、WAN 对照 CGNAT/无法确认、外部源可关闭与变更告警） |
| 日报/周报/月报与运营商报障报告 | ✅ 已完成 | `reports/generator.go`, `reports/export.go`, `ReportsView.vue`（上周期环比、监测覆盖率区分、网关对照与 MTR 留证、HTML/PDF/CSV 脱敏导出） |
| 全量测试与 12 页 Chrome 验收 | ✅ 已通过 | 12 个 Go 包 `go test -race -count=1` 全绿；Headless Chrome 全 12 页面（含未登录公开总览、宽带测速、网络设备、质量报告）0 Console Error / 0 JS 异常 / 0 横向溢出 |

## 6. 未完成项（后续阶段规划）与已知说明

- **未完成（按计划归属 Phase 4）**：
  - Phase 4：OpenAI/Ollama AI 故障分析（默认关闭、数据可追溯）、只读 MCP Server、多探针架构与多宽带质量对比。
- **已知环境限制与注意事项**：
  1. 本机开发机无公网 IPv6 路由，公网 IPv6 探测未在公网链路实测（IPv6 代码路径已通过 `[::1]` 单元测试与双栈参数校验）；请在具备公网 IPv6 的 Linux 服务器上使用 `./scripts/verify-ipv6.sh` 完成公网 IPv6 实测。
  2. 开发机存在本地 TUN 代理网卡 (`utun4`)，因此部分测试中默认网关与外网 RTT 受代理路由影响；部署到家庭 Linux 旁路机/服务器后将直接反映物理宽带真实链路。
  3. 30 目标 7×24 小时长期稳态压力测试需在实际 Linux 服务器连续运行 24 小时以上后进一步复核实际磁盘增长曲线。
