-- HomeNet Monitor SQLite Schema v3 (Phase 3: Speedtest, Bufferbloat, SNMP, Public IP, Quality Reports)
-- Backward-compatible additive migration on top of Schema v1 & v2.

CREATE TABLE IF NOT EXISTS speedtest_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    trigger_type TEXT NOT NULL DEFAULT 'manual',
    provider TEXT NOT NULL DEFAULT 'http',
    server_name TEXT NOT NULL DEFAULT '',
    download_mbps REAL NOT NULL DEFAULT 0,
    upload_mbps REAL NOT NULL DEFAULT 0,
    idle_rtt_ms REAL,
    down_loaded_rtt_ms REAL,
    up_loaded_rtt_ms REAL,
    bidi_loaded_rtt_ms REAL,
    down_delta_ms REAL,
    up_delta_ms REAL,
    bidi_delta_ms REAL,
    jitter_ms REAL,
    loss_pct REAL NOT NULL DEFAULT 0,
    down_compliance_pct REAL,
    up_compliance_pct REAL,
    bytes_used INTEGER NOT NULL DEFAULT 0,
    period_tag TEXT NOT NULL DEFAULT 'daytime',
    is_bufferbloat INTEGER NOT NULL DEFAULT 0,
    bufferbloat_grade TEXT NOT NULL DEFAULT '',
    grade_standard_note TEXT NOT NULL DEFAULT '',
    sqm_recommendation TEXT NOT NULL DEFAULT '',
    deferred_reason TEXT NOT NULL DEFAULT '',
    error_msg TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_speedtest_ts ON speedtest_results(ts);

CREATE TABLE IF NOT EXISTS snmp_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 161,
    device_type TEXT NOT NULL DEFAULT 'router',
    version TEXT NOT NULL DEFAULT 'v2c',
    community_enc TEXT NOT NULL DEFAULT '',
    v3_username TEXT NOT NULL DEFAULT '',
    v3_security TEXT NOT NULL DEFAULT 'authPriv',
    v3_auth_proto TEXT NOT NULL DEFAULT 'SHA',
    v3_auth_pass_enc TEXT NOT NULL DEFAULT '',
    v3_priv_proto TEXT NOT NULL DEFAULT 'AES',
    v3_priv_pass_enc TEXT NOT NULL DEFAULT '',
    poll_interval_sec INTEGER NOT NULL DEFAULT 15,
    wan_interface TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    sys_descr TEXT NOT NULL DEFAULT '',
    sys_name TEXT NOT NULL DEFAULT '',
    last_polled_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS snmp_device_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    cpu_pct REAL,
    mem_pct REAL,
    uptime_sec INTEGER NOT NULL DEFAULT 0,
    wan_ip TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (device_id) REFERENCES snmp_devices(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_snmp_dev_ts ON snmp_device_samples(device_id, ts);

CREATE TABLE IF NOT EXISTS snmp_interface_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    if_index INTEGER NOT NULL DEFAULT 0,
    if_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'other',
    oper_status TEXT NOT NULL DEFAULT 'unknown',
    speed_mbps INTEGER NOT NULL DEFAULT 0,
    in_octets INTEGER NOT NULL DEFAULT 0,
    out_octets INTEGER NOT NULL DEFAULT 0,
    is_64bit INTEGER NOT NULL DEFAULT 1,
    rx_mbps REAL NOT NULL DEFAULT 0,
    tx_mbps REAL NOT NULL DEFAULT 0,
    in_errors INTEGER NOT NULL DEFAULT 0,
    out_errors INTEGER NOT NULL DEFAULT 0,
    in_discards INTEGER NOT NULL DEFAULT 0,
    out_discards INTEGER NOT NULL DEFAULT 0,
    counter_event TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (device_id) REFERENCES snmp_devices(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_snmp_if_dev_ts ON snmp_interface_samples(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_snmp_if_role_ts ON snmp_interface_samples(role, ts);

CREATE TABLE IF NOT EXISTS public_ip_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    ipv4 TEXT NOT NULL DEFAULT '',
    ipv6 TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    geo TEXT NOT NULL DEFAULT '',
    router_wan_ip TEXT NOT NULL DEFAULT '',
    cgnat_status TEXT NOT NULL DEFAULT 'unconfirmed',
    cgnat_reason TEXT NOT NULL DEFAULT '',
    ipv4_changed INTEGER NOT NULL DEFAULT 0,
    ipv6_changed INTEGER NOT NULL DEFAULT 0,
    query_sources TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_public_ip_ts ON public_ip_history(ts);

CREATE TABLE IF NOT EXISTS quality_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_code TEXT NOT NULL UNIQUE,
    report_type TEXT NOT NULL,
    title TEXT NOT NULL,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    generated_at INTEGER NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_type_gen ON quality_reports(report_type, generated_at);
