# HomeNet Monitor 开发路线图 (ROADMAP)

## 第一阶段：MVP 完整闭环（已完成 ✅）

- [x] 开发环境检测与架构/数据库/API 文档设计
- [x] Go 后端基础框架（Chi、SSE、优雅退出、配置管理、嵌入式前端）
- [x] SQLite WAL 存储层、独立 DAL 接口、批量写入器与多级聚合/自动清理
- [x] 安全认证（首次密码初始化、bcrypt、Session/Bearer 鉴权、敏感配置 AES-256-GCM）
- [x] 探测目标管理（16 分组、默认网关自动发现、默认模板、可达性预检、CSV 导入导出）
- [x] 原生探测引擎：ICMP（SmokePing 周期多包、1秒级网关探测、精确抖动与 P95/P99）、TCP、DNS（UDP/TCP/DoT/DoH、A/AAAA）、HTTP/HTTPS（分阶段瀑布耗时、证书有效期、限流）
- [x] 完整 IPv4 与 IPv6 双栈支持
- [x] 基础分层故障事件检测（防止单目标误报宽带故障）与可解释健康评分
- [x] 探针自监控与系统设置/热备份
- [x] Vue 3 + TypeScript + Element Plus + ECharts 运维大屏界面（深浅主题、SmokePing 延迟阴影图、HTTP 瀑布图、实时推送）
- [x] Dockerfile、Docker Compose、环境检查/一键部署/备份恢复脚本、运维手册与自动化测试

## 第二阶段：深度路径分析、规则诊断与多渠道告警（已完成 ✅）

- [x] 集成 MTR / Traceroute（IPv4/IPv6，ICMP/TCP/UDP，手动/定时/异常自动触发）
- [x] 离线 ASN 与 GeoIP 归属表集成，历史路径 Diff 对比（严格区分中间跳 ICMP 限速与转发丢包）
- [x] 故障现场自动取证包（前15分钟/故障高频/恢复后15分钟、路由表、MTR、网关与系统负载快照、默认隐私脱敏、HTML/PDF/CSV 一键导出）
- [x] 完整 12 场景 L1–L7 规则诊断引擎（含晚高峰周期性拥塞、路由变化与探针自身异常自动降低其他诊断置信度）
- [x] 网络质量日历热力图（GitHub 贡献图风格：横轴日期、纵轴小时，点击单元格查看明细并高亮晚高峰）
- [x] 多渠道告警（Web / Telegram / 企业微信 / Server酱 / Bark / Email / Webhook、冷却抑制、维护窗口、断网暂存恢复补发、外部心跳监测）

## 第三阶段：测速、Bufferbloat、网络设备与运营商报障报告

- [ ] 宽带测速适配器（Speedtest CLI / iperf3 / 自定义 HTTP 测速、签约带宽达标率、高负载避让、负载测试标签防误报）
- [ ] Bufferbloat 缓冲膨胀测试（空闲/下载/上传/双向满载 RTT 增量、A+~F 可配置评级、SQM/CAKE/FQ-CoDel 建议）
- [ ] SNMP v2c/v3 网络设备监测（64位计数器、重启与回绕处理、OpenWrt/iStoreOS 扩展）
- [ ] 公网 IPv4/IPv6 监测、历史变化记录与疑似 CGNAT 检测
- [ ] 自动生成日报/周报/月报与运营商报障专用报告（PDF/HTML/CSV）

## 第四阶段：AI 智能分析与分布式扩展

- [ ] OpenAI API 兼容大模型分析接口（支持本地 Ollama / 自定义模型，默认关闭，严格基于真实数据溯源）
- [ ] 只读 MCP Server 接口（供 AI 助手查询网络质量、故障和历史数据）
- [ ] 多探针中心化/轻量化扩展与多宽带线路对比
- [ ] 外部心跳监测接口（解决家庭宽带彻底中断时的离网告警盲区）
