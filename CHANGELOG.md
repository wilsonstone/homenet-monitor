# Changelog

All notable changes to HomeNet Monitor will be documented in this file.

## [0.2.0-phase2] - 2026-12-26

### Changed
- **Web 监控大屏深度视觉与交互重设计（Precision Telemetry / Obsidian Signal & Alabaster Lab）**：
  - 重构深色/浅色设计令牌系统（`theme.css`, `index.html`, `stores/app.ts`），集成 `color-scheme`、`theme-color` 动态同步、WCAG AA 对比度文本层级、`:focus-visible` 键盘焦点环、`prefers-reduced-motion` 支持与自定义滚动条。
  - 重设计侧边栏分组导航（实时监测 / 协议与路径 / 运维与治理 / 扩展与系统）与几何 SVG 脉搏品牌标识，顶部栏支持滚动状态分隔与移动端防溢出。
  - 消除卡片套卡片冗余边框：首页顶部采用 7 格一体化细线分隔遥测条（`.telemetry-strip`），可解释健康评分升级为 SVG 圆环仪表 + 2×3 细线进度条矩阵与计算公式按需展开切换。
  - 统一优化 SmokePing、质量趋势图、DNS 对比、HTTP 瀑布图、MTR 逐跳阶梯图及 14/30 天日历热力图配色、图例留白与键盘无障碍操作，通过 1440×900 深/浅色及 390×844 移动端零横向溢出实测验收。

### Added
- **公开只读网络总览模式（免登录状态页）** (`GET /api/v1/public/overview`, `router/index.ts`, `OverviewView.vue`, `MainLayout.vue`)：系统完成初始化后，未登录访问首页即可直接查看实时网络状态、基础质量指标条及网络健康评分与 6 维度可解释拆解（支持时间范围切换与公式查看）；严格剥离内网 IP、探测目标列表、故障明细与敏感配置，进入管理页面自动引导登录并支持登录后安全回跳。
- **MTR / Traceroute & Path Analysis** (`internal/probe/mtr.go`, `asn_offline.go`, `RoutingView.vue`): IPv4/IPv6 + ICMP/UDP/TCP multi-round hop tracking, offline ASN/ISP/Geo lookup, intermediate ICMP rate-limiting anti-false-positive detection, scheduled core MTR, and historical path diff.
- **12-Scenario L1–L7 Rule Diagnosis Engine** (`internal/events/engine.go`): Full coverage across local gateway, WAN/ISP, cross-ISP, international, DNS, transport/app, multi-day evening peak congestion, uplink bufferbloat hook, IPv6, single-target isolation, route-change latency surge, and L1 probe self-anomaly confidence downgrade.
- **Automatic Incident Forensics & Export** (`internal/forensics/`): Bounded-concurrency & cooldown-protected capture of pre-15m/during/post-15m metrics, gateway/NIC/system/route/DNS/MTR snapshots, default privacy masking, and one-click HTML / PDF / CSV export.
- **GitHub-Style Calendar Quality Heatmap** (`HeatmapCalendar.vue`, `/api/v1/metrics/heatmap`): 14d/30d Date × Hour grid with green/yellow/orange/red/gray levels, evening peak summary, and clickable hourly detail inspector.
- **Multi-Channel Alerting & Offline Replay Queue** (`internal/notify/`, `AlertsView.vue`): Web SSE, Telegram, WeCom, ServerChan, Bark, Email (SMTP/TLS), and HMAC-signed Webhook with AES-256-GCM secret encryption, cooldown/silence/maintenance windows, SQLite offline retry queue with automatic recovery replay, and external heartbeat monitor.
- SQLite Schema v2 backward-compatible migration (`migrations_v2.sql`).

## [0.1.0-phase1] - 2026-12-26

### Added
- Project architecture, database schema, API specification, roadmap, and `AGENTS.md` handoff guide.
- Phase 1 MVP backend (Go + Chi + pure-Go SQLite WAL) and frontend (Vue 3 + TypeScript + Element Plus + ECharts).
- Native probers: ICMP (SmokePing-style multi-packet, IPv4/IPv6), TCP, DNS (UDP/TCP/DoT/DoH, A/AAAA), HTTP/HTTPS (stage timing waterfall, TLS cert expiry).
- Target management with 16 operational groups, default gateway auto-detection, reachability check, and CSV import/export.
- Batch metric writer, multi-granularity rollup aggregator (1m/5m/1h/1d with exact sample-based P95/P99), and automated data retention.
- Explainable Network Health Score (0-100) and multi-target incident engine.
- Self-monitoring metrics, online SQLite hot backup, Docker & Docker Compose deployment, and Linux environment check scripts.
