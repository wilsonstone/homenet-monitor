# AGENTS.md — HomeNet Monitor 协作与交接指南

本文档用于确保后续 Agent 或工程师能够无缝接手开发、测试与发布。

## 1. 项目概况

- **项目名称**：HomeNet Monitor（家庭宽带网络质量监测平台）
- **当前阶段**：Phase 3 已完成（`v0.3.0-phase3`，详见 `docs/PROGRESS.md` 与 `ROADMAP.md`）
- **技术栈**：
  - 后端：Go (`go.mod` 在项目根目录)，路由 `go-chi/chi/v5`，数据库纯 Go SQLite (`modernc.org/sqlite`)
  - 前端：`web/` 目录（Vue 3 + TypeScript + Vite + Element Plus + ECharts + Pinia），构建产物输出至 `web/dist` 并通过 `web/embed.go` 嵌入 Go 二进制。

## 2. 铁律与红线（不可违背）

1. **严禁伪造监测数据**：不得使用随机数或静态假数据冒充真实探测结果；模拟数据仅允许在单元测试中显式构造。
2. **严禁空壳按钮**：UI 上每个操作按钮必须连接真实后端逻辑；尚未实现的 Phase 2/3/4 页面必须诚实展示规划状态与后端能力标志，不得伪装已完成。
3. **指标计算严谨**：
   - 抖动 = 相邻成功包 RTT 差值绝对值的平均值；丢包不参与 RTT 差值而计入丢包率。
   - P95/P99 必须从原始成功包 RTT 样本计算，**严禁**对多个周期的百分位数求平均。
   - 缺少样本时必须显示“数据不足”，不得当作 100% 正常计分。
   - 单一目标不可达严禁判定为家庭宽带故障。
4. **安全红线**：
   - 严禁将用户输入拼接进 Shell 命令；所有探测使用原生网络库或参数化安全调用。
   - 默认仅监听 `127.0.0.1:8080`；Docker 禁用 `privileged: true`，仅保留最小权限 `NET_RAW`。
   - 敏感配置必须经 `internal/crypto` AES-256-GCM 加密后入库，禁止在日志中打印密钥、密码或 Token。

## 3. 常用开发与验证命令

> 注意：在 macOS 开发机上，Homebrew 工具位于 `/opt/homebrew/bin`。

```bash
# 编译前端（产物自动进入 web/dist，供 Go 嵌入）
cd web && npm install && npm run build

# 运行 Go 后端单元测试与竞态检测
go test -v ./...

# 本地编译单二进制（含嵌入式前端）
go build -o bin/homenet-monitor ./cmd/homenet

# 启动本地服务（默认监听 127.0.0.1:8080，数据保存在 ./data）
./bin/homenet-monitor

# 构建多架构兼容 Docker 镜像
docker build -t homenet-monitor:latest .
```

## 4. 关键模块入口

- `cmd/homenet/main.go`：主程序装配、信号处理与优雅关闭。
- `internal/store/sqlite/`：SQLite schema 迁移、CRUD、批量写入、聚合查询。
- `internal/probe/`：ICMP/TCP/DNS/HTTP 探测器与统计数学函数。
- `internal/scheduler/`：并发任务调度器、目标变更热更新。
- `internal/events/`：故障检测引擎（单目标与多目标分层判定）。
- `internal/health/`：可解释 0-100 健康评分模型。
- `internal/retention/`：1m/5m/1h/1d 自动聚合与过期数据清理。
- `internal/speedtest/`：HTTP / Speedtest CLI / iperf3 宽带测速与 4 阶段 Bufferbloat 监测（带 `load_test_tag` 标记与高负载避让）。
- `internal/snmp/`：SNMP v2c/v3 只读 64 位计数器采集与 OpenWrt/iStoreOS 适配。
- `internal/publicip/`：公网 IPv4/IPv6、变更历史与疑似 CGNAT 检测。
- `internal/reports/`：日报/周报/月报与运营商报障报告生成及 HTML/PDF/CSV 脱敏导出。
- `internal/api/`：全部 RESTful API 与 SSE 推送。

## 5. 后续阶段接力提示

- 接手 Phase 4 时，在 `internal/ai/` 预留并实现默认关闭的 OpenAI 兼容 / 本地 Ollama 数据追溯诊断接口（严格仅在用户显式授权后调用外部模型），在 `internal/mcp/` 实现只读 MCP Server 接口，并扩展多探针 / 多宽带对比能力。
- 每次完成功能后务必同步更新 `docs/PROGRESS.md` 与 `CHANGELOG.md`。
