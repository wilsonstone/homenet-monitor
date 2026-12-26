-- HomeNet Monitor SQLite Schema v1 (WAL Mode)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    is_secret INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    group_name TEXT NOT NULL,
    probe_type TEXT NOT NULL,
    address TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 0,
    ip_version TEXT NOT NULL DEFAULT 'auto',
    interval_sec INTEGER NOT NULL DEFAULT 10,
    timeout_ms INTEGER NOT NULL DEFAULT 2000,
    packet_count INTEGER NOT NULL DEFAULT 5,
    packet_interval_ms INTEGER NOT NULL DEFAULT 200,
    source_ip TEXT NOT NULL DEFAULT '',
    interface_name TEXT NOT NULL DEFAULT '',
    dns_protocol TEXT NOT NULL DEFAULT 'udp',
    dns_query_domain TEXT NOT NULL DEFAULT '',
    dns_record_type TEXT NOT NULL DEFAULT 'A',
    http_method TEXT NOT NULL DEFAULT 'GET',
    http_expected_status INTEGER NOT NULL DEFAULT 200,
    http_headers_json TEXT NOT NULL DEFAULT '{}',
    http_max_bytes INTEGER NOT NULL DEFAULT 262144,
    loss_warn_pct REAL NOT NULL DEFAULT 2.0,
    latency_warn_ms REAL NOT NULL DEFAULT 100.0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    is_core INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_targets_group ON targets(group_name);
CREATE INDEX IF NOT EXISTS idx_targets_enabled ON targets(enabled);

CREATE TABLE IF NOT EXISTS icmp_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    resolved_ip TEXT NOT NULL DEFAULT '',
    ip_version TEXT NOT NULL DEFAULT 'ipv4',
    sent INTEGER NOT NULL,
    received INTEGER NOT NULL,
    loss_rate REAL NOT NULL,
    consecutive_loss INTEGER NOT NULL DEFAULT 0,
    min_rtt REAL,
    max_rtt REAL,
    avg_rtt REAL,
    median_rtt REAL,
    jitter REAL,
    stddev REAL,
    rtt_samples_json TEXT NOT NULL DEFAULT '[]',
    load_test_tag INTEGER NOT NULL DEFAULT 0,
    error_msg TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_icmp_target_ts ON icmp_metrics(target_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_icmp_ts ON icmp_metrics(ts);

CREATE TABLE IF NOT EXISTS tcp_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    resolved_ip TEXT NOT NULL DEFAULT '',
    ip_version TEXT NOT NULL DEFAULT 'ipv4',
    success INTEGER NOT NULL,
    connect_ms REAL,
    error_type TEXT NOT NULL DEFAULT 'none',
    error_msg TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_tcp_target_ts ON tcp_metrics(target_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_tcp_ts ON tcp_metrics(ts);

CREATE TABLE IF NOT EXISTS dns_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    server TEXT NOT NULL,
    protocol TEXT NOT NULL,
    domain TEXT NOT NULL,
    record_type TEXT NOT NULL,
    success INTEGER NOT NULL,
    latency_ms REAL,
    rcode TEXT NOT NULL DEFAULT '',
    answers_json TEXT NOT NULL DEFAULT '[]',
    min_ttl INTEGER NOT NULL DEFAULT 0,
    answer_changed INTEGER NOT NULL DEFAULT 0,
    error_msg TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_dns_target_ts ON dns_metrics(target_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_metrics(ts);

CREATE TABLE IF NOT EXISTS http_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    url TEXT NOT NULL,
    resolved_ip TEXT NOT NULL DEFAULT '',
    success INTEGER NOT NULL,
    status_code INTEGER NOT NULL DEFAULT 0,
    dns_ms REAL NOT NULL DEFAULT 0,
    tcp_ms REAL NOT NULL DEFAULT 0,
    tls_ms REAL NOT NULL DEFAULT 0,
    ttfb_ms REAL NOT NULL DEFAULT 0,
    download_ms REAL NOT NULL DEFAULT 0,
    total_ms REAL NOT NULL DEFAULT 0,
    content_bytes INTEGER NOT NULL DEFAULT 0,
    tls_cert_days_left INTEGER NOT NULL DEFAULT -1,
    error_category TEXT NOT NULL DEFAULT 'none',
    error_msg TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_http_target_ts ON http_metrics(target_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_http_ts ON http_metrics(ts);

CREATE TABLE IF NOT EXISTS metrics_rollup (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    granularity TEXT NOT NULL,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    probe_type TEXT NOT NULL,
    bucket_ts INTEGER NOT NULL,
    sample_count INTEGER NOT NULL,
    success_count INTEGER NOT NULL,
    availability REAL NOT NULL,
    avg_loss REAL NOT NULL,
    min_rtt REAL,
    max_rtt REAL,
    avg_rtt REAL,
    median_rtt REAL,
    p95_rtt REAL,
    p99_rtt REAL,
    avg_jitter REAL,
    UNIQUE(granularity, target_id, bucket_ts)
);

CREATE INDEX IF NOT EXISTS idx_rollup_lookup ON metrics_rollup(granularity, target_id, bucket_ts DESC);
CREATE INDEX IF NOT EXISTS idx_rollup_gran_ts ON metrics_rollup(granularity, bucket_ts);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_code TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'open',
    severity TEXT NOT NULL DEFAULT 'warning',
    fault_type TEXT NOT NULL,
    scope TEXT NOT NULL,
    likely_layer TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 60,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    counter_evidence_json TEXT NOT NULL DEFAULT '[]',
    affected_target_ids TEXT NOT NULL DEFAULT '[]',
    started_at INTEGER NOT NULL,
    resolved_at INTEGER,
    duration_sec INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_incidents_status_started ON incidents(status, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_started ON incidents(started_at DESC);

CREATE TABLE IF NOT EXISTS sys_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    cpu_pct REAL NOT NULL,
    mem_rss_mb REAL NOT NULL,
    goroutines INTEGER NOT NULL,
    disk_free_gb REAL NOT NULL,
    db_size_mb REAL NOT NULL,
    probe_queue_depth INTEGER NOT NULL,
    probe_success_rate REAL NOT NULL,
    schedule_lag_ms REAL NOT NULL,
    nic_errors INTEGER NOT NULL DEFAULT 0,
    uptime_sec INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sys_metrics_ts ON sys_metrics(ts DESC);
