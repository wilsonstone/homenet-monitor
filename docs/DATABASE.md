# HomeNet Monitor 数据库设计文档

## 1. 存储引擎配置

- 引擎：SQLite 3（纯 Go `modernc.org/sqlite`）
- 关键 PRAGMA 配置（连接初始化自动生效）：
  - `PRAGMA journal_mode = WAL;`（支持读写并发、断电安全恢复）
  - `PRAGMA synchronous = NORMAL;`（兼顾 WAL 安全性与低磁盘写放大）
  - `PRAGMA busy_timeout = 5000;`
  - `PRAGMA foreign_keys = ON;`
  - `PRAGMA temp_store = MEMORY;`
  - `PRAGMA cache_size = -16000;`（约 16MB 页缓存，控制内存占用）

## 2. 数据表结构（Phase 1 Schema v1）

### 2.1 `users`（管理员账户）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 主键 |
| username | TEXT UNIQUE | 用户名（默认 `admin`） |
| password_hash | TEXT | bcrypt 哈希 |
| role | TEXT | 角色（`admin`） |
| created_at | INTEGER | Unix 秒时间戳 |
| updated_at | INTEGER | Unix 秒时间戳 |

### 2.2 `settings`（系统配置，支持敏感项加密）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| key | TEXT PK | 配置键 |
| value | TEXT | 明文或 `enc:v1:...` 密文（AES-256-GCM） |
| is_secret | INTEGER | 是否敏感配置（0/1） |
| updated_at | INTEGER | Unix 秒时间戳 |

### 2.3 `targets`（监测目标配置）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 目标 ID |
| name | TEXT | 目标显示名称 |
| group_name | TEXT | 所属分组（家庭路由器/国内公共DNS/国际互联网等16类） |
| probe_type | TEXT | 探测类型：`icmp` / `tcp` / `dns` / `http` |
| address | TEXT | IP / 域名 / HTTP(S) URL |
| port | INTEGER | TCP 端口或 DNS 端口（可选） |
| ip_version | TEXT | `auto` / `ipv4` / `ipv6` |
| interval_sec | INTEGER | 探测周期（秒），支持网关 1 秒级 |
| timeout_ms | INTEGER | 单次超时时间（毫秒） |
| packet_count | INTEGER | ICMP 每周期包数（默认 5） |
| packet_interval_ms | INTEGER | ICMP 包间隔（默认 200ms） |
| source_ip | TEXT | 指定源 IP（可选） |
| interface_name | TEXT | 指定出口网卡（可选） |
| dns_protocol | TEXT | DNS 协议：`udp` / `tcp` / `dot` / `doh` |
| dns_query_domain | TEXT | DNS 解析测试域名（如 `www.baidu.com`） |
| dns_record_type | TEXT | `A` / `AAAA` |
| http_method | TEXT | `GET` / `HEAD` |
| http_expected_status | INTEGER | 期望状态码（默认 200，0 表示 2xx/3xx 均可） |
| http_headers_json | TEXT | 自定义请求头 JSON |
| http_max_bytes | INTEGER | 最大下载字节数（默认 262144 = 256KB） |
| loss_warn_pct | REAL | 丢包告警阈值（%） |
| latency_warn_ms | REAL | 延迟告警阈值（ms） |
| tags_json | TEXT | 标签数组 JSON（如 `["domestic","telecom"]`） |
| is_core | INTEGER | 是否核心连通性目标（用于故障关联与健康分） |
| enabled | INTEGER | 是否启用（0/1） |
| description | TEXT | 备注 |
| created_at | INTEGER | 创建时间 |
| updated_at | INTEGER | 更新时间 |

### 2.4 `icmp_metrics`（高频 ICMP 原始探测记录）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 自增主键 |
| target_id | INTEGER FK | 关联 `targets.id` (ON DELETE CASCADE) |
| ts | INTEGER | 探测时间（Unix 毫秒） |
| resolved_ip | TEXT | 实际解析 IP |
| ip_version | TEXT | 实际探测协议族 `ipv4` / `ipv6` |
| sent | INTEGER | 发送包数 |
| received | INTEGER | 收到回包数 |
| loss_rate | REAL | 丢包率（0-100） |
| consecutive_loss | INTEGER | 当前连续全丢包周期数 |
| min_rtt | REAL | 最小时延 ms（无回包时 NULL） |
| max_rtt | REAL | 最大时延 ms |
| avg_rtt | REAL | 平均时延 ms |
| median_rtt | REAL | 中位数时延 ms |
| jitter | REAL | 抖动 ms |
| stddev | REAL | 标准差 ms |
| rtt_samples_json | TEXT | 原始成功包 RTT 数组 JSON（用于跨周期精确计算 P95/P99 与 SmokePing 烟雾绘制） |
| load_test_tag | INTEGER | 是否测速期间采集（0/1，为 Phase 3 预留） |
| error_msg | TEXT | 错误信息（如有） |

索引：`idx_icmp_target_ts (target_id, ts DESC)`、`idx_icmp_ts (ts)`。

### 2.5 `tcp_metrics`（TCP 探测记录）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 主键 |
| target_id | INTEGER FK | 目标 ID |
| ts | INTEGER | Unix 毫秒 |
| resolved_ip | TEXT | 解析 IP |
| ip_version | TEXT | `ipv4` / `ipv6` |
| success | INTEGER | 0/1 |
| connect_ms | REAL | 建连耗时 ms |
| error_type | TEXT | `none`/`timeout`/`connection_refused`/`dns_error`/`network_unreachable`/`reset`/`other` |
| error_msg | TEXT | 原始错误详情 |

### 2.6 `dns_metrics`（DNS 质量监测记录）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 主键 |
| target_id | INTEGER FK | 目标 ID |
| ts | INTEGER | Unix 毫秒 |
| server | TEXT | DNS 服务器地址/URL |
| protocol | TEXT | `udp`/`tcp`/`dot`/`doh` |
| domain | TEXT | 查询域名 |
| record_type | TEXT | `A`/`AAAA` |
| success | INTEGER | 0/1 |
| latency_ms | REAL | 解析耗时 ms |
| rcode | TEXT | 返回状态码（`NOERROR`/`SERVFAIL`/`NXDOMAIN`/`TIMEOUT`等） |
| answers_json | TEXT | 返回 IP 列表 JSON |
| min_ttl | INTEGER | 最小 TTL 秒 |
| answer_changed | INTEGER | 相比上次结果是否发生集合变化（仅供提示，不直接判定污染） |
| error_msg | TEXT | 错误详情 |

### 2.7 `http_metrics`（HTTP/HTTPS 分阶段监测记录）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 主键 |
| target_id | INTEGER FK | 目标 ID |
| ts | INTEGER | Unix 毫秒 |
| url | TEXT | 实际请求 URL |
| resolved_ip | TEXT | 实际连接 IP |
| success | INTEGER | 0/1 |
| status_code | INTEGER | HTTP 状态码 |
| dns_ms | REAL | DNS 解析耗时 |
| tcp_ms | REAL | TCP 建连耗时 |
| tls_ms | REAL | TLS 握手耗时 |
| ttfb_ms | REAL | 首字节耗时 |
| download_ms | REAL | 内容下载耗时 |
| total_ms | REAL | 总耗时 |
| content_bytes | INTEGER | 实际下载字节数 |
| tls_cert_days_left | INTEGER | TLS 证书剩余有效天数（-1 表示非 HTTPS 或未获取到） |
| error_category | TEXT | `none`/`network_error`/`dns_error`/`tls_error`/`http_error`/`access_restricted`/`service_error` |
| error_msg | TEXT | 错误详情 |

### 2.8 `metrics_rollup`（多级聚合表：1m / 5m / 1h / 1d）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 主键 |
| granularity | TEXT | `1m` / `5m` / `1h` / `1d` |
| target_id | INTEGER FK | 目标 ID |
| probe_type | TEXT | `icmp` / `tcp` / `dns` / `http` |
| bucket_ts | INTEGER | 聚合时间桶起点（Unix 毫秒） |
| sample_count | INTEGER | 窗口内探测周期数 |
| success_count | INTEGER | 成功周期数 |
| availability | REAL | 可用率（%） |
| avg_loss | REAL | 平均丢包率（%） |
| min_rtt | REAL | 窗口最小时延 |
| max_rtt | REAL | 窗口最大时延 |
| avg_rtt | REAL | 窗口平均时延 |
| median_rtt | REAL | 窗口精确中位数（基于原始 RTT 样本计算） |
| p95_rtt | REAL | 窗口精确 P95（基于原始 RTT 样本计算） |
| p99_rtt | REAL | 窗口精确 P99（基于原始 RTT 样本计算） |
| avg_jitter | REAL | 平均抖动 |

唯一索引：`uq_rollup (granularity, target_id, bucket_ts)`。

### 2.9 `incidents`（基础故障事件表）
| 字段 | 类型 | 说明 |
| --- | --- | --- |
| id | INTEGER PK | 主键 |
| event_code | TEXT UNIQUE | 独立事件编号（如 `INC-20261226-0001`） |
| status | TEXT | `open` / `resolved` |
| severity | TEXT | `info` / `warning` / `critical` |
| fault_type | TEXT | 故障分类（`local_network` / `wan_or_isp` / `dns_anomaly` / `ipv6_issue` / `international_issue` / `target_specific` / `probe_self` 等） |
| scope | TEXT | 影响范围描述 |
| likely_layer | TEXT | L1-L7 疑似层级 |
| confidence | INTEGER | 置信度 0-100 |
| title | TEXT | 事件标题 |
| summary | TEXT | 诊断摘要（明确为推断而非已确认定论） |
| evidence_json | TEXT | 判断依据与关联目标快照 JSON |
| counter_evidence_json | TEXT | 反向证据 JSON |
| affected_target_ids | TEXT | 受影响目标 ID JSON |
| started_at | INTEGER | 故障开始时间（Unix 毫秒） |
| resolved_at | INTEGER | 恢复时间（NULL 表示持续中） |
| duration_sec | INTEGER | 持续时长（秒） |

### 2.10 `sys_metrics`（系统自监控采样表）
记录 `ts`, `cpu_pct`, `mem_rss_mb`, `goroutines`, `disk_free_gb`, `db_size_mb`, `probe_queue_depth`, `probe_success_rate`, `schedule_lag_ms`, `nic_errors`, `uptime_sec`。

## 3. 数据保留策略与存储容量估算

默认保留策略（可在“系统设置”调整）：
- 原始高频数据（`icmp_metrics`/`tcp_metrics`/`dns_metrics`/`http_metrics`）：**7 天**
- 1 分钟聚合数据：**90 天**
- 5 分钟聚合数据：**365 天**
- 1 小时聚合数据：**1095 天（3 年）**
- 每日聚合数据：**长期保存（0 = 不清理）**
- 故障事件与现场数据：**365 天**

**容量估算（30 目标基准）**：
- 假设 20 个 ICMP（10s 周期）+ 4 个 TCP（30s）+ 3 个 DNS（30s）+ 3 个 HTTP（60s）：
  - 每天原始行数 ≈ $20\times 8640 + 4\times 2880 + 3\times 2880 + 3\times 1440 \approx 197,280$ 行/天。
  - 每行含索引约 260 字节 → 每日原始增长 ≈ 51 MB，7 天滚动保持 ≈ **360 MB**。
  - 1m 聚合（30 目标 × 1440/天 × 90 天 ≈ 388 万行 × 140B）≈ **540 MB**。
  - 5m（365 天）+ 1h（3 年）+ 1d + 事件合计 ≈ **350 MB**。
  - **长期稳态总占用约 1.25 GB – 2.0 GB**，远低于 10 GB 目标上限。
