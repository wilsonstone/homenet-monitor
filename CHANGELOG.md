# Changelog

All notable changes to HomeNet Monitor will be documented in this file.

## [0.1.0-phase1] - 2026-12-26

### Added
- Project architecture, database schema, API specification, roadmap, and `AGENTS.md` handoff guide.
- Phase 1 MVP backend (Go + Chi + pure-Go SQLite WAL) and frontend (Vue 3 + TypeScript + Element Plus + ECharts).
- Native probers: ICMP (SmokePing-style multi-packet, IPv4/IPv6), TCP, DNS (UDP/TCP/DoT/DoH, A/AAAA), HTTP/HTTPS (stage timing waterfall, TLS cert expiry).
- Target management with 16 operational groups, default gateway auto-detection, reachability check, and CSV import/export.
- Batch metric writer, multi-granularity rollup aggregator (1m/5m/1h/1d with exact sample-based P95/P99), and automated data retention.
- Explainable Network Health Score (0-100) and multi-target incident engine.
- Self-monitoring metrics, online SQLite hot backup, Docker & Docker Compose deployment, and Linux environment check scripts.
