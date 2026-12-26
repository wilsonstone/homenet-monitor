# HomeNet Monitor RESTful API 文档 (v1)

基础路径：`/api/v1`  
内容格式：`application/json; charset=utf-8`  
鉴权方式：登录成功后下发 `HttpOnly` Cookie (`homenet_session`)，同时支持请求头 `Authorization: Bearer <token>`。

## 1. 健康检查与系统能力（免鉴权/通用）

- `GET /api/v1/health`：探针存活检查（返回服务版本、运行时长、数据库状态）
- `GET /api/v1/auth/status`：返回是否已完成首次初始化（`initialized: bool`）、当前登录状态与用户名
- `POST /api/v1/auth/setup`：首次运行设置管理员密码（仅当 `initialized == false` 时允许）
- `POST /api/v1/auth/login`：管理员登录，返回 Session Cookie 和 Bearer Token
- `POST /api/v1/auth/logout`：退出登录并清除 Cookie
- `POST /api/v1/auth/password`：修改当前管理员密码（需鉴权）

## 2. 探测目标管理 (`/api/v1/targets`)

- `GET /api/v1/targets`：查询所有探测目标（支持 `?group=&probe_type=&enabled=` 过滤，附带最新一次探测状态摘要）
- `POST /api/v1/targets`：创建探测目标（严格校验地址、端口、频率与超时）
- `PUT /api/v1/targets/{id}`：更新目标配置并实时通知调度器重载
- `DELETE /api/v1/targets/{id}`：删除目标并停止其探测任务
- `POST /api/v1/targets/{id}/toggle`：快速启用/停用目标
- `POST /api/v1/targets/test`：对指定目标或临时参数立即执行一次真实可达性探测并返回结果
- `GET /api/v1/targets/templates`：获取内置默认目标模板（包含自动识别的本机默认网关）
- `POST /api/v1/targets/templates/apply`：批量导入选中的默认目标模板
- `POST /api/v1/targets/verify-reachability`：对候选目标列表执行并发可达性验证
- `GET /api/v1/targets/export.csv`：导出所有探测目标为 CSV
- `POST /api/v1/targets/import.csv`：从 CSV 批量导入探测目标

## 3. 网络总览与指标查询 (`/api/v1/overview`, `/api/v1/metrics`)

时间范围参数（通用）：`?range=15m|1h|6h|24h|7d|30d` 或 `?from=<unix_ms>&to=<unix_ms>`。

- `GET /api/v1/overview`：网络总览聚合数据
  - `health_score`（总分、等级、各维度得分、扣分原因与公式说明、`data_sufficient`）
  - `kpis`（当前状态、今日可用率、平均延迟、当前丢包率、当前抖动、今日故障次数、今日中断时长）
  - `trend`（时间序列平均延迟与丢包趋势）
  - `group_comparison`（国内 vs 国际、电信/移动/联通分组对比）
  - `ip_version_comparison`（IPv4 vs IPv6 质量对比）
  - `dns_ranking`（DNS 服务器响应时间与成功率排行）
  - `recent_incidents`（最近异常事件列表）
- `GET /api/v1/metrics/icmp`：查询 ICMP / SmokePing 时序数据（`?target_id=1&range=24h` 或多目标 `?target_ids=1,2,3`）
  - 返回单周期 `min/median/avg/max/loss_rate/jitter/rtt_samples/resolved_ip` 以及窗口精确统计 `summary`（含精确 `p95`/`p99`/`availability`）
- `GET /api/v1/metrics/tcp`：查询 TCP 建连耗时、成功率与错误分类分布
- `GET /api/v1/metrics/dns`：查询 DNS 解析耗时、RCODE 分布、解析 IP 历史与服务器横向对比
- `GET /api/v1/metrics/http`：查询 HTTP/HTTPS 分阶段瀑布数据（DNS/TCP/TLS/TTFB/Download）、证书剩余天数与错误分类
- `GET /api/v1/reports/export`：导出选定时间段真实监测数据报告（`?format=csv|json&range=24h`）

## 4. 故障事件与实时推送

- `GET /api/v1/incidents`：查询故障事件列表（`?status=open|resolved&limit=50`）
- `GET /api/v1/incidents/{id}`：获取单个故障事件的完整证据、反向证据及关联指标
- `POST /api/v1/incidents/{id}/resolve`：手动确认并标记事件已恢复
- `GET /api/v1/stream`：SSE 实时事件流（推送最新探测心跳、健康分刷新、故障产生与恢复）

## 5. 系统自监控与设置 (`/api/v1/system`)

- `GET /api/v1/system/info`：操作系统、架构、网卡列表、检测到的默认网关、版本及各阶段能力清单
- `GET /api/v1/system/selfmon`：探针自监控实时指标及近期历史（CPU、内存、磁盘、DB 大小、调度延迟、任务成功率、运行时间）
- `GET /api/v1/system/settings`：获取系统配置（保留策略、默认网关、并发限制等；敏感字段脱敏显示）
- `PUT /api/v1/system/settings`：更新保留策略与运行参数
- `POST /api/v1/system/retention/run`：手动触发一次聚合与过期清理维护
- `POST /api/v1/system/backup`：触发 SQLite 在线一致性热备份（`VACUUM INTO`），返回备份文件名与下载接口
- `GET /api/v1/system/backups`：列出本地备份文件
