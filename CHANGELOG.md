# Changelog

All notable changes to HomeNet Monitor will be documented in this file.

## [0.2.0-phase2] - 2026-12-26

### Added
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
