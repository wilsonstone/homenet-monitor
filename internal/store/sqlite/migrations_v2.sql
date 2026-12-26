-- HomeNet Monitor SQLite Schema v2 (Phase 2: Routing/MTR, Forensics, Alerts & Offline Queue)

CREATE TABLE IF NOT EXISTS route_traces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL DEFAULT 0,
    target_name TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL,
    resolved_ip TEXT NOT NULL DEFAULT '',
    ip_version TEXT NOT NULL DEFAULT 'ipv4',
    protocol TEXT NOT NULL DEFAULT 'icmp',
    trigger_type TEXT NOT NULL DEFAULT 'manual',
    ts INTEGER NOT NULL,
    total_hops INTEGER NOT NULL DEFAULT 0,
    reached INTEGER NOT NULL DEFAULT 0,
    dest_avg_ms REAL,
    dest_loss_rate REAL NOT NULL DEFAULT 0,
    path_signature TEXT NOT NULL DEFAULT '',
    path_changed INTEGER NOT NULL DEFAULT 0,
    hops_json TEXT NOT NULL DEFAULT '[]',
    analysis_json TEXT NOT NULL DEFAULT '{}',
    error_msg TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_route_traces_target_ts ON route_traces(target_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_route_traces_addr_ts ON route_traces(address, ts DESC);
CREATE INDEX IF NOT EXISTS idx_route_traces_ts ON route_traces(ts DESC);

CREATE TABLE IF NOT EXISTS incident_forensics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL UNIQUE REFERENCES incidents(id) ON DELETE CASCADE,
    event_code TEXT NOT NULL,
    captured_at INTEGER NOT NULL,
    post_captured_at INTEGER,
    gateway_status_json TEXT NOT NULL DEFAULT '{}',
    system_snapshot_json TEXT NOT NULL DEFAULT '{}',
    nic_snapshot_json TEXT NOT NULL DEFAULT '[]',
    route_table_json TEXT NOT NULL DEFAULT '[]',
    dns_checks_json TEXT NOT NULL DEFAULT '[]',
    mtr_traces_json TEXT NOT NULL DEFAULT '[]',
    ipv4_ok INTEGER NOT NULL DEFAULT 0,
    ipv6_ok INTEGER NOT NULL DEFAULT 0,
    pre_metrics_json TEXT NOT NULL DEFAULT '[]',
    during_metrics_json TEXT NOT NULL DEFAULT '[]',
    post_metrics_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_forensics_incident ON incident_forensics(incident_id);

CREATE TABLE IF NOT EXISTS alert_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'warning',
    enabled INTEGER NOT NULL DEFAULT 1,
    threshold_value REAL NOT NULL DEFAULT 0,
    threshold_extra REAL NOT NULL DEFAULT 0,
    cooldown_sec INTEGER NOT NULL DEFAULT 300,
    notify_on_recovery INTEGER NOT NULL DEFAULT 1,
    silenced_until INTEGER NOT NULL DEFAULT 0,
    maint_window_start TEXT NOT NULL DEFAULT '',
    maint_window_end TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_code TEXT NOT NULL DEFAULT '',
    rule_key TEXT NOT NULL DEFAULT '',
    channel_id INTEGER NOT NULL DEFAULT 0,
    channel_name TEXT NOT NULL DEFAULT '',
    channel_type TEXT NOT NULL DEFAULT 'web',
    severity TEXT NOT NULL DEFAULT 'warning',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    is_recovery INTEGER NOT NULL DEFAULT 0,
    is_replayed INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'sent',
    retry_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    triggered_at INTEGER NOT NULL,
    delivered_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_alert_deliveries_status_retry ON alert_deliveries(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_triggered ON alert_deliveries(triggered_at DESC);
