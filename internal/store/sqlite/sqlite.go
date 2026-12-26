package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store"
)

//go:embed migrations.sql
var schemaSQL string

//go:embed migrations_v2.sql
var schemaV2SQL string

//go:embed migrations_v3.sql
var schemaV3SQL string

type SQLiteStore struct {
	db     *sql.DB // serialized writer pool (MaxOpenConns=1) prevents SQLITE_BUSY under concurrent writes
	readDB *sql.DB // concurrent WAL reader pool (MaxOpenConns=4)
	dbPath string
}

var _ store.Store = (*SQLiteStore)(nil)

// Open initializes the SQLite database in WAL mode and runs schema migrations.
func Open(dbPath string) (*SQLiteStore, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)", dbPath)
	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(30 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := writeDB.PingContext(ctx); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	if _, err := writeDB.ExecContext(ctx, schemaSQL); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}
	if _, err := writeDB.ExecContext(ctx, schemaV2SQL); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("apply migrations v2: %w", err)
	}
	if _, err := writeDB.ExecContext(ctx, schemaV3SQL); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("apply migrations v3: %w", err)
	}
	// Backward-compatible schema v2 column upgrade on existing Phase 1 databases
	_, _ = writeDB.ExecContext(ctx, `ALTER TABLE incidents ADD COLUMN troubleshooting_steps_json TEXT NOT NULL DEFAULT '[]'`)
	_, _ = writeDB.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, ?)`, time.Now().Unix())
	_, _ = writeDB.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, ?)`, time.Now().Unix())
	_, _ = writeDB.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, ?)`, time.Now().Unix())

	readDSN := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=query_only(ON)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-8000)", dbPath)
	readDB, err := sql.Open("sqlite", readDSN)
	if err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("open sqlite reader: %w", err)
	}
	readDB.SetMaxOpenConns(4)
	readDB.SetMaxIdleConns(2)
	readDB.SetConnMaxLifetime(30 * time.Minute)

	return &SQLiteStore{db: writeDB, readDB: readDB, dbPath: dbPath}, nil
}

func (s *SQLiteStore) Close() error {
	if s.readDB != nil {
		_ = s.readDB.Close()
	}
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
	return s.db.Close()
}

func (s *SQLiteStore) DBPath() string {
	return s.dbPath
}

func (s *SQLiteStore) DBSizeBytes() int64 {
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(s.dbPath + suffix); err == nil {
			total += st.Size()
		}
	}
	return total
}

func (s *SQLiteStore) BackupTo(ctx context.Context, destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	_ = os.Remove(destPath)
	// Safe quote escaping for VACUUM INTO file path
	safe := strings.ReplaceAll(destPath, "'", "''")
	_, err := s.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", safe))
	return err
}

func (s *SQLiteStore) Checkpoint(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `PRAGMA optimize;`)
	return err
}

// --- Users ---

func (s *SQLiteStore) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *SQLiteStore) CreateUser(ctx context.Context, u *model.User) error {
	now := time.Now().Unix()
	if u.Role == "" {
		u.Role = "admin"
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, u.Role, now, now)
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	u.CreatedAt = now
	u.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	var u model.User
	err := s.readDB.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, created_at, updated_at FROM users WHERE username = ?`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *SQLiteStore) UpdateUserPassword(ctx context.Context, userID int64, hash string) error {
	now := time.Now().Unix()
	// Guarantee updated_at strictly increases even if changed within the same second so old tokens are immediately invalidated.
	_, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = CASE WHEN updated_at >= ? THEN updated_at + 1 ELSE ? END WHERE id = ?`,
		hash, now, now, userID)
	return err
}

// --- Settings ---

func (s *SQLiteStore) GetSetting(ctx context.Context, key string) (string, bool, bool, error) {
	var val string
	var sec int
	err := s.readDB.QueryRowContext(ctx, `SELECT value, is_secret FROM settings WHERE key = ?`, key).Scan(&val, &sec)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, nil
	}
	if err != nil {
		return "", false, false, err
	}
	return val, sec == 1, true, nil
}

func (s *SQLiteStore) SetSetting(ctx context.Context, key, value string, isSecret bool) error {
	sec := 0
	if isSecret {
		sec = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (key, value, is_secret, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, is_secret=excluded.is_secret, updated_at=excluded.updated_at`,
		key, value, sec, time.Now().Unix())
	return err
}

func (s *SQLiteStore) ListSettings(ctx context.Context) (map[string]struct {
	Value    string
	IsSecret bool
}, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT key, value, is_secret FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]struct {
		Value    string
		IsSecret bool
	})
	for rows.Next() {
		var k, v string
		var sec int
		if err := rows.Scan(&k, &v, &sec); err != nil {
			return nil, err
		}
		out[k] = struct {
			Value    string
			IsSecret bool
		}{Value: v, IsSecret: sec == 1}
	}
	return out, rows.Err()
}

// --- Targets ---

const targetCols = `id, name, group_name, probe_type, address, port, ip_version,
	interval_sec, timeout_ms, packet_count, packet_interval_ms, source_ip, interface_name,
	dns_protocol, dns_query_domain, dns_record_type,
	http_method, http_expected_status, http_headers_json, http_max_bytes,
	loss_warn_pct, latency_warn_ms, tags_json, is_core, enabled, description, created_at, updated_at`

func scanTarget(sc interface{ Scan(...any) error }) (model.Target, error) {
	var t model.Target
	var headersJSON, tagsJSON string
	var isCore, enabled int
	err := sc.Scan(
		&t.ID, &t.Name, &t.GroupName, &t.ProbeType, &t.Address, &t.Port, &t.IPVersion,
		&t.IntervalSec, &t.TimeoutMs, &t.PacketCount, &t.PacketIntervalMs, &t.SourceIP, &t.InterfaceName,
		&t.DNSProtocol, &t.DNSQueryDomain, &t.DNSRecordType,
		&t.HTTPMethod, &t.HTTPExpectedStatus, &headersJSON, &t.HTTPMaxBytes,
		&t.LossWarnPct, &t.LatencyWarnMs, &tagsJSON, &isCore, &enabled, &t.Description, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return t, err
	}
	t.IsCore = isCore == 1
	t.Enabled = enabled == 1
	if headersJSON != "" {
		_ = json.Unmarshal([]byte(headersJSON), &t.HTTPHeaders)
	}
	if tagsJSON != "" {
		_ = json.Unmarshal([]byte(tagsJSON), &t.Tags)
	}
	if t.Tags == nil {
		t.Tags = []string{}
	}
	return t, nil
}

func (s *SQLiteStore) ListTargets(ctx context.Context) ([]model.Target, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT `+targetCols+` FROM targets ORDER BY is_core DESC, group_name ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.Target, 0)
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetTarget(ctx context.Context, id int64) (*model.Target, error) {
	row := s.readDB.QueryRowContext(ctx, `SELECT `+targetCols+` FROM targets WHERE id = ?`, id)
	t, err := scanTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *SQLiteStore) CreateTarget(ctx context.Context, t *model.Target) error {
	now := time.Now().Unix()
	headersJSON, _ := json.Marshal(t.HTTPHeaders)
	if t.HTTPHeaders == nil {
		headersJSON = []byte("{}")
	}
	tagsJSON, _ := json.Marshal(t.Tags)
	if t.Tags == nil {
		tagsJSON = []byte("[]")
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO targets (
		name, group_name, probe_type, address, port, ip_version,
		interval_sec, timeout_ms, packet_count, packet_interval_ms, source_ip, interface_name,
		dns_protocol, dns_query_domain, dns_record_type,
		http_method, http_expected_status, http_headers_json, http_max_bytes,
		loss_warn_pct, latency_warn_ms, tags_json, is_core, enabled, description, created_at, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.Name, t.GroupName, t.ProbeType, t.Address, t.Port, t.IPVersion,
		t.IntervalSec, t.TimeoutMs, t.PacketCount, t.PacketIntervalMs, t.SourceIP, t.InterfaceName,
		t.DNSProtocol, t.DNSQueryDomain, t.DNSRecordType,
		t.HTTPMethod, t.HTTPExpectedStatus, string(headersJSON), t.HTTPMaxBytes,
		t.LossWarnPct, t.LatencyWarnMs, string(tagsJSON), boolInt(t.IsCore), boolInt(t.Enabled), t.Description, now, now,
	)
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	t.CreatedAt = now
	t.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateTarget(ctx context.Context, t *model.Target) error {
	now := time.Now().Unix()
	headersJSON, _ := json.Marshal(t.HTTPHeaders)
	if t.HTTPHeaders == nil {
		headersJSON = []byte("{}")
	}
	tagsJSON, _ := json.Marshal(t.Tags)
	if t.Tags == nil {
		tagsJSON = []byte("[]")
	}
	_, err := s.db.ExecContext(ctx, `UPDATE targets SET
		name=?, group_name=?, probe_type=?, address=?, port=?, ip_version=?,
		interval_sec=?, timeout_ms=?, packet_count=?, packet_interval_ms=?, source_ip=?, interface_name=?,
		dns_protocol=?, dns_query_domain=?, dns_record_type=?,
		http_method=?, http_expected_status=?, http_headers_json=?, http_max_bytes=?,
		loss_warn_pct=?, latency_warn_ms=?, tags_json=?, is_core=?, enabled=?, description=?, updated_at=?
		WHERE id=?`,
		t.Name, t.GroupName, t.ProbeType, t.Address, t.Port, t.IPVersion,
		t.IntervalSec, t.TimeoutMs, t.PacketCount, t.PacketIntervalMs, t.SourceIP, t.InterfaceName,
		t.DNSProtocol, t.DNSQueryDomain, t.DNSRecordType,
		t.HTTPMethod, t.HTTPExpectedStatus, string(headersJSON), t.HTTPMaxBytes,
		t.LossWarnPct, t.LatencyWarnMs, string(tagsJSON), boolInt(t.IsCore), boolInt(t.Enabled), t.Description, now, t.ID,
	)
	if err == nil {
		t.UpdatedAt = now
	}
	return err
}

func (s *SQLiteStore) DeleteTarget(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM targets WHERE id = ?`, id)
	return err
}

func (s *SQLiteStore) SetTargetEnabled(ctx context.Context, id int64, enabled bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE targets SET enabled = ?, updated_at = ? WHERE id = ?`,
		boolInt(enabled), time.Now().Unix(), id)
	return err
}

// --- Batch Metric Writes ---

func (s *SQLiteStore) WriteICMPBatch(ctx context.Context, rows []model.ICMPMetric) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO icmp_metrics (
		target_id, ts, resolved_ip, ip_version, sent, received, loss_rate, consecutive_loss,
		min_rtt, max_rtt, avg_rtt, median_rtt, jitter, stddev, rtt_samples_json, load_test_tag, error_msg
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range rows {
		samplesJSON, _ := json.Marshal(r.RTTSamples)
		if r.RTTSamples == nil {
			samplesJSON = []byte("[]")
		}
		if _, err := stmt.ExecContext(ctx,
			r.TargetID, r.TS, r.ResolvedIP, r.IPVersion, r.Sent, r.Received, r.LossRate, r.ConsecutiveLoss,
			nullFloat(r.MinRTT), nullFloat(r.MaxRTT), nullFloat(r.AvgRTT), nullFloat(r.MedianRTT),
			nullFloat(r.Jitter), nullFloat(r.StdDev), string(samplesJSON), boolInt(r.LoadTestTag), r.ErrorMsg,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) WriteTCPBatch(ctx context.Context, rows []model.TCPMetric) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO tcp_metrics (
		target_id, ts, resolved_ip, ip_version, success, connect_ms, error_type, error_msg
	) VALUES (?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx,
			r.TargetID, r.TS, r.ResolvedIP, r.IPVersion, boolInt(r.Success), nullFloat(r.ConnectMs), r.ErrorType, r.ErrorMsg,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) WriteDNSBatch(ctx context.Context, rows []model.DNSMetric) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO dns_metrics (
		target_id, ts, server, protocol, domain, record_type, success, latency_ms,
		rcode, answers_json, min_ttl, answer_changed, error_msg
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range rows {
		ansJSON, _ := json.Marshal(r.Answers)
		if r.Answers == nil {
			ansJSON = []byte("[]")
		}
		if _, err := stmt.ExecContext(ctx,
			r.TargetID, r.TS, r.Server, r.Protocol, r.Domain, r.RecordType, boolInt(r.Success),
			nullFloat(r.LatencyMs), r.RCode, string(ansJSON), r.MinTTL, boolInt(r.AnswerChanged), r.ErrorMsg,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) WriteHTTPBatch(ctx context.Context, rows []model.HTTPMetric) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO http_metrics (
		target_id, ts, url, resolved_ip, success, status_code,
		dns_ms, tcp_ms, tls_ms, ttfb_ms, download_ms, total_ms,
		content_bytes, tls_cert_days_left, error_category, error_msg
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx,
			r.TargetID, r.TS, r.URL, r.ResolvedIP, boolInt(r.Success), r.StatusCode,
			r.DNSMs, r.TCPMs, r.TLSMs, r.TTFBMs, r.DownloadMs, r.TotalMs,
			r.ContentBytes, r.TLSCertDaysLeft, r.ErrorCategory, r.ErrorMsg,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- Metric Queries ---

func (s *SQLiteStore) QueryICMPMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.ICMPMetric, error) {
	var rows *sql.Rows
	var err error
	const cols = `id, target_id, ts, resolved_ip, ip_version, sent, received, loss_rate, consecutive_loss,
		min_rtt, max_rtt, avg_rtt, median_rtt, jitter, stddev, rtt_samples_json, load_test_tag, error_msg`
	if targetID > 0 {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (
				SELECT `+cols+` FROM icmp_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?
			) ORDER BY ts ASC`, targetID, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM icmp_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC`,
				targetID, fromMs, toMs)
		}
	} else {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (
				SELECT `+cols+` FROM icmp_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?
			) ORDER BY ts ASC`, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM icmp_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts ASC`,
				fromMs, toMs)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanICMPRows(rows)
}

func (s *SQLiteStore) QueryICMPMetricsMulti(ctx context.Context, targetIDs []int64, fromMs, toMs int64) ([]model.ICMPMetric, error) {
	if len(targetIDs) == 0 {
		return s.QueryICMPMetrics(ctx, 0, fromMs, toMs, 20000)
	}
	placeholders := make([]string, len(targetIDs))
	args := make([]any, 0, len(targetIDs)+2)
	for i, id := range targetIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	args = append(args, fromMs, toMs)
	q := fmt.Sprintf(`SELECT id, target_id, ts, resolved_ip, ip_version, sent, received, loss_rate, consecutive_loss,
		min_rtt, max_rtt, avg_rtt, median_rtt, jitter, stddev, rtt_samples_json, load_test_tag, error_msg
		FROM icmp_metrics WHERE target_id IN (%s) AND ts >= ? AND ts <= ? ORDER BY ts ASC`, strings.Join(placeholders, ","))
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanICMPRows(rows)
}

func scanICMPRows(rows *sql.Rows) ([]model.ICMPMetric, error) {
	out := make([]model.ICMPMetric, 0)
	for rows.Next() {
		var m model.ICMPMetric
		var minR, maxR, avgR, medR, jit, sd sql.NullFloat64
		var samplesJSON string
		var loadTag int
		if err := rows.Scan(
			&m.ID, &m.TargetID, &m.TS, &m.ResolvedIP, &m.IPVersion, &m.Sent, &m.Received, &m.LossRate, &m.ConsecutiveLoss,
			&minR, &maxR, &avgR, &medR, &jit, &sd, &samplesJSON, &loadTag, &m.ErrorMsg,
		); err != nil {
			return nil, err
		}
		m.MinRTT = ptrFloat(minR)
		m.MaxRTT = ptrFloat(maxR)
		m.AvgRTT = ptrFloat(avgR)
		m.MedianRTT = ptrFloat(medR)
		m.Jitter = ptrFloat(jit)
		m.StdDev = ptrFloat(sd)
		m.LoadTestTag = loadTag == 1
		if samplesJSON != "" {
			_ = json.Unmarshal([]byte(samplesJSON), &m.RTTSamples)
		}
		if m.RTTSamples == nil {
			m.RTTSamples = []float64{}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) QueryTCPMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.TCPMetric, error) {
	const cols = `id, target_id, ts, resolved_ip, ip_version, success, connect_ms, error_type, error_msg`
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (SELECT `+cols+` FROM tcp_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC`, targetID, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM tcp_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC`, targetID, fromMs, toMs)
		}
	} else {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (SELECT `+cols+` FROM tcp_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC`, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM tcp_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts ASC`, fromMs, toMs)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.TCPMetric, 0)
	for rows.Next() {
		var m model.TCPMetric
		var suc int
		var conn sql.NullFloat64
		if err := rows.Scan(&m.ID, &m.TargetID, &m.TS, &m.ResolvedIP, &m.IPVersion, &suc, &conn, &m.ErrorType, &m.ErrorMsg); err != nil {
			return nil, err
		}
		m.Success = suc == 1
		m.ConnectMs = ptrFloat(conn)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) QueryDNSMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.DNSMetric, error) {
	const cols = `id, target_id, ts, server, protocol, domain, record_type, success, latency_ms, rcode, answers_json, min_ttl, answer_changed, error_msg`
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (SELECT `+cols+` FROM dns_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC`, targetID, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM dns_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC`, targetID, fromMs, toMs)
		}
	} else {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (SELECT `+cols+` FROM dns_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC`, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM dns_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts ASC`, fromMs, toMs)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.DNSMetric, 0)
	for rows.Next() {
		var m model.DNSMetric
		var suc, changed int
		var lat sql.NullFloat64
		var ansJSON string
		if err := rows.Scan(&m.ID, &m.TargetID, &m.TS, &m.Server, &m.Protocol, &m.Domain, &m.RecordType, &suc, &lat, &m.RCode, &ansJSON, &m.MinTTL, &changed, &m.ErrorMsg); err != nil {
			return nil, err
		}
		m.Success = suc == 1
		m.AnswerChanged = changed == 1
		m.LatencyMs = ptrFloat(lat)
		if ansJSON != "" {
			_ = json.Unmarshal([]byte(ansJSON), &m.Answers)
		}
		if m.Answers == nil {
			m.Answers = []string{}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) QueryHTTPMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.HTTPMetric, error) {
	const cols = `id, target_id, ts, url, resolved_ip, success, status_code, dns_ms, tcp_ms, tls_ms, ttfb_ms, download_ms, total_ms, content_bytes, tls_cert_days_left, error_category, error_msg`
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (SELECT `+cols+` FROM http_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC`, targetID, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM http_metrics WHERE target_id = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC`, targetID, fromMs, toMs)
		}
	} else {
		if limit > 0 {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (SELECT `+cols+` FROM http_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC`, fromMs, toMs, limit)
		} else {
			rows, err = s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM http_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts ASC`, fromMs, toMs)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.HTTPMetric, 0)
	for rows.Next() {
		var m model.HTTPMetric
		var suc int
		if err := rows.Scan(&m.ID, &m.TargetID, &m.TS, &m.URL, &m.ResolvedIP, &suc, &m.StatusCode,
			&m.DNSMs, &m.TCPMs, &m.TLSMs, &m.TTFBMs, &m.DownloadMs, &m.TotalMs,
			&m.ContentBytes, &m.TLSCertDaysLeft, &m.ErrorCategory, &m.ErrorMsg); err != nil {
			return nil, err
		}
		m.Success = suc == 1
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) QueryRollups(ctx context.Context, granularity string, targetID int64, fromMs, toMs int64) ([]model.MetricRollup, error) {
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		rows, err = s.readDB.QueryContext(ctx, `SELECT id, granularity, target_id, probe_type, bucket_ts, sample_count, success_count,
			availability, avg_loss, min_rtt, max_rtt, avg_rtt, median_rtt, p95_rtt, p99_rtt, avg_jitter
			FROM metrics_rollup WHERE granularity = ? AND target_id = ? AND bucket_ts >= ? AND bucket_ts <= ? ORDER BY bucket_ts ASC`,
			granularity, targetID, fromMs, toMs)
	} else {
		rows, err = s.readDB.QueryContext(ctx, `SELECT id, granularity, target_id, probe_type, bucket_ts, sample_count, success_count,
			availability, avg_loss, min_rtt, max_rtt, avg_rtt, median_rtt, p95_rtt, p99_rtt, avg_jitter
			FROM metrics_rollup WHERE granularity = ? AND bucket_ts >= ? AND bucket_ts <= ? ORDER BY bucket_ts ASC`,
			granularity, fromMs, toMs)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.MetricRollup, 0)
	for rows.Next() {
		var r model.MetricRollup
		var minR, maxR, avgR, medR, p95, p99, jit sql.NullFloat64
		if err := rows.Scan(&r.ID, &r.Granularity, &r.TargetID, &r.ProbeType, &r.BucketTS, &r.SampleCount, &r.SuccessCount,
			&r.Availability, &r.AvgLoss, &minR, &maxR, &avgR, &medR, &p95, &p99, &jit); err != nil {
			return nil, err
		}
		r.MinRTT = ptrFloat(minR)
		r.MaxRTT = ptrFloat(maxR)
		r.AvgRTT = ptrFloat(avgR)
		r.MedianRTT = ptrFloat(medR)
		r.P95RTT = ptrFloat(p95)
		r.P99RTT = ptrFloat(p99)
		r.AvgJitter = ptrFloat(jit)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertRollups(ctx context.Context, rollups []model.MetricRollup) error {
	if len(rollups) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO metrics_rollup (
		granularity, target_id, probe_type, bucket_ts, sample_count, success_count,
		availability, avg_loss, min_rtt, max_rtt, avg_rtt, median_rtt, p95_rtt, p99_rtt, avg_jitter
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(granularity, target_id, bucket_ts) DO UPDATE SET
		sample_count=excluded.sample_count, success_count=excluded.success_count,
		availability=excluded.availability, avg_loss=excluded.avg_loss,
		min_rtt=excluded.min_rtt, max_rtt=excluded.max_rtt, avg_rtt=excluded.avg_rtt,
		median_rtt=excluded.median_rtt, p95_rtt=excluded.p95_rtt, p99_rtt=excluded.p99_rtt,
		avg_jitter=excluded.avg_jitter`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range rollups {
		if _, err := stmt.ExecContext(ctx,
			r.Granularity, r.TargetID, r.ProbeType, r.BucketTS, r.SampleCount, r.SuccessCount,
			r.Availability, r.AvgLoss, nullFloat(r.MinRTT), nullFloat(r.MaxRTT), nullFloat(r.AvgRTT),
			nullFloat(r.MedianRTT), nullFloat(r.P95RTT), nullFloat(r.P99RTT), nullFloat(r.AvgJitter),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- Latest Snapshots ---

func (s *SQLiteStore) LatestICMPByTarget(ctx context.Context) (map[int64]model.ICMPMetric, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT m.id, m.target_id, m.ts, m.resolved_ip, m.ip_version, m.sent, m.received, m.loss_rate, m.consecutive_loss,
		m.min_rtt, m.max_rtt, m.avg_rtt, m.median_rtt, m.jitter, m.stddev, m.rtt_samples_json, m.load_test_tag, m.error_msg
		FROM icmp_metrics m
		INNER JOIN (SELECT target_id, MAX(ts) AS max_ts FROM icmp_metrics GROUP BY target_id) latest
		ON m.target_id = latest.target_id AND m.ts = latest.max_ts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanICMPRows(rows)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]model.ICMPMetric, len(list))
	for _, m := range list {
		out[m.TargetID] = m
	}
	return out, nil
}

func (s *SQLiteStore) LatestTCPByTarget(ctx context.Context) (map[int64]model.TCPMetric, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT m.id, m.target_id, m.ts, m.resolved_ip, m.ip_version, m.success, m.connect_ms, m.error_type, m.error_msg
		FROM tcp_metrics m
		INNER JOIN (SELECT target_id, MAX(ts) AS max_ts FROM tcp_metrics GROUP BY target_id) latest
		ON m.target_id = latest.target_id AND m.ts = latest.max_ts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]model.TCPMetric)
	for rows.Next() {
		var m model.TCPMetric
		var suc int
		var conn sql.NullFloat64
		if err := rows.Scan(&m.ID, &m.TargetID, &m.TS, &m.ResolvedIP, &m.IPVersion, &suc, &conn, &m.ErrorType, &m.ErrorMsg); err != nil {
			return nil, err
		}
		m.Success = suc == 1
		m.ConnectMs = ptrFloat(conn)
		out[m.TargetID] = m
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LatestDNSByTarget(ctx context.Context) (map[int64]model.DNSMetric, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT m.id, m.target_id, m.ts, m.server, m.protocol, m.domain, m.record_type, m.success, m.latency_ms, m.rcode, m.answers_json, m.min_ttl, m.answer_changed, m.error_msg
		FROM dns_metrics m
		INNER JOIN (SELECT target_id, MAX(ts) AS max_ts FROM dns_metrics GROUP BY target_id) latest
		ON m.target_id = latest.target_id AND m.ts = latest.max_ts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]model.DNSMetric)
	for rows.Next() {
		var m model.DNSMetric
		var suc, changed int
		var lat sql.NullFloat64
		var ansJSON string
		if err := rows.Scan(&m.ID, &m.TargetID, &m.TS, &m.Server, &m.Protocol, &m.Domain, &m.RecordType, &suc, &lat, &m.RCode, &ansJSON, &m.MinTTL, &changed, &m.ErrorMsg); err != nil {
			return nil, err
		}
		m.Success = suc == 1
		m.AnswerChanged = changed == 1
		m.LatencyMs = ptrFloat(lat)
		_ = json.Unmarshal([]byte(ansJSON), &m.Answers)
		out[m.TargetID] = m
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LatestHTTPByTarget(ctx context.Context) (map[int64]model.HTTPMetric, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT m.id, m.target_id, m.ts, m.url, m.resolved_ip, m.success, m.status_code, m.dns_ms, m.tcp_ms, m.tls_ms, m.ttfb_ms, m.download_ms, m.total_ms, m.content_bytes, m.tls_cert_days_left, m.error_category, m.error_msg
		FROM http_metrics m
		INNER JOIN (SELECT target_id, MAX(ts) AS max_ts FROM http_metrics GROUP BY target_id) latest
		ON m.target_id = latest.target_id AND m.ts = latest.max_ts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]model.HTTPMetric)
	for rows.Next() {
		var m model.HTTPMetric
		var suc int
		if err := rows.Scan(&m.ID, &m.TargetID, &m.TS, &m.URL, &m.ResolvedIP, &suc, &m.StatusCode,
			&m.DNSMs, &m.TCPMs, &m.TLSMs, &m.TTFBMs, &m.DownloadMs, &m.TotalMs,
			&m.ContentBytes, &m.TLSCertDaysLeft, &m.ErrorCategory, &m.ErrorMsg); err != nil {
			return nil, err
		}
		m.Success = suc == 1
		out[m.TargetID] = m
	}
	return out, rows.Err()
}

// --- Incidents ---

func (s *SQLiteStore) CreateIncident(ctx context.Context, inc *model.Incident) error {
	evJSON, _ := json.Marshal(inc.Evidence)
	cevJSON, _ := json.Marshal(inc.CounterEvidence)
	stepsJSON, _ := json.Marshal(inc.TroubleshootingSteps)
	if inc.TroubleshootingSteps == nil {
		stepsJSON = []byte("[]")
	}
	idsJSON, _ := json.Marshal(inc.AffectedTargetIDs)
	var resolved sql.NullInt64
	if inc.ResolvedAt != nil {
		resolved = sql.NullInt64{Int64: *inc.ResolvedAt, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO incidents (
		event_code, status, severity, fault_type, scope, likely_layer, confidence,
		title, summary, evidence_json, counter_evidence_json, troubleshooting_steps_json, affected_target_ids,
		started_at, resolved_at, duration_sec
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		inc.EventCode, inc.Status, inc.Severity, inc.FaultType, inc.Scope, inc.LikelyLayer, inc.Confidence,
		inc.Title, inc.Summary, string(evJSON), string(cevJSON), string(stepsJSON), string(idsJSON),
		inc.StartedAt, resolved, inc.DurationSec,
	)
	if err != nil {
		return err
	}
	inc.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) UpdateIncident(ctx context.Context, inc *model.Incident) error {
	evJSON, _ := json.Marshal(inc.Evidence)
	cevJSON, _ := json.Marshal(inc.CounterEvidence)
	stepsJSON, _ := json.Marshal(inc.TroubleshootingSteps)
	if inc.TroubleshootingSteps == nil {
		stepsJSON = []byte("[]")
	}
	idsJSON, _ := json.Marshal(inc.AffectedTargetIDs)
	var resolved sql.NullInt64
	if inc.ResolvedAt != nil {
		resolved = sql.NullInt64{Int64: *inc.ResolvedAt, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE incidents SET
		status=?, severity=?, fault_type=?, scope=?, likely_layer=?, confidence=?,
		title=?, summary=?, evidence_json=?, counter_evidence_json=?, troubleshooting_steps_json=?, affected_target_ids=?,
		resolved_at=?, duration_sec=? WHERE id=?`,
		inc.Status, inc.Severity, inc.FaultType, inc.Scope, inc.LikelyLayer, inc.Confidence,
		inc.Title, inc.Summary, string(evJSON), string(cevJSON), string(stepsJSON), string(idsJSON),
		resolved, inc.DurationSec, inc.ID,
	)
	return err
}

func scanIncident(sc interface{ Scan(...any) error }) (model.Incident, error) {
	var inc model.Incident
	var evJSON, cevJSON, stepsJSON, idsJSON string
	var resolved sql.NullInt64
	err := sc.Scan(&inc.ID, &inc.EventCode, &inc.Status, &inc.Severity, &inc.FaultType, &inc.Scope, &inc.LikelyLayer,
		&inc.Confidence, &inc.Title, &inc.Summary, &evJSON, &cevJSON, &stepsJSON, &idsJSON,
		&inc.StartedAt, &resolved, &inc.DurationSec)
	if err != nil {
		return inc, err
	}
	if resolved.Valid {
		v := resolved.Int64
		inc.ResolvedAt = &v
	}
	_ = json.Unmarshal([]byte(evJSON), &inc.Evidence)
	_ = json.Unmarshal([]byte(cevJSON), &inc.CounterEvidence)
	_ = json.Unmarshal([]byte(stepsJSON), &inc.TroubleshootingSteps)
	_ = json.Unmarshal([]byte(idsJSON), &inc.AffectedTargetIDs)
	if inc.Evidence == nil {
		inc.Evidence = []string{}
	}
	if inc.CounterEvidence == nil {
		inc.CounterEvidence = []string{}
	}
	if inc.TroubleshootingSteps == nil {
		inc.TroubleshootingSteps = []string{}
	}
	if inc.AffectedTargetIDs == nil {
		inc.AffectedTargetIDs = []int64{}
	}
	return inc, nil
}

func (s *SQLiteStore) GetIncident(ctx context.Context, id int64) (*model.Incident, error) {
	row := s.readDB.QueryRowContext(ctx, `SELECT id, event_code, status, severity, fault_type, scope, likely_layer,
		confidence, title, summary, evidence_json, counter_evidence_json, troubleshooting_steps_json, affected_target_ids,
		started_at, resolved_at, duration_sec FROM incidents WHERE id = ?`, id)
	inc, err := scanIncident(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if hm, err := s.HasIncidentForensics(ctx, []int64{inc.ID}); err == nil {
		inc.HasForensics = hm[inc.ID]
	}
	return &inc, nil
}

func (s *SQLiteStore) ListIncidents(ctx context.Context, status string, fromMs, toMs int64, limit int) ([]model.Incident, error) {
	if limit <= 0 {
		limit = 100
	}
	where := make([]string, 0, 3)
	args := make([]any, 0, 4)
	if status != "" && status != "all" {
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if fromMs > 0 {
		where = append(where, "started_at >= ?")
		args = append(args, fromMs)
	}
	if toMs > 0 {
		where = append(where, "started_at <= ?")
		args = append(args, toMs)
	}
	q := `SELECT id, event_code, status, severity, fault_type, scope, likely_layer,
		confidence, title, summary, evidence_json, counter_evidence_json, troubleshooting_steps_json, affected_target_ids,
		started_at, resolved_at, duration_sec FROM incidents`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY started_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.Incident, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inc)
		ids = append(ids, inc.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hm, err := s.HasIncidentForensics(ctx, ids); err == nil {
		for i := range out {
			out[i].HasForensics = hm[out[i].ID]
		}
	}
	return out, nil
}

func (s *SQLiteStore) ListOpenIncidents(ctx context.Context) ([]model.Incident, error) {
	return s.ListIncidents(ctx, "open", 0, 0, 200)
}

func (s *SQLiteStore) MaxIncidentID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	if err := s.readDB.QueryRowContext(ctx, `SELECT MAX(id) FROM incidents`).Scan(&id); err != nil {
		return 0, err
	}
	if !id.Valid {
		return 0, nil
	}
	return id.Int64, nil
}

// --- Self-Monitoring & Retention ---

func (s *SQLiteStore) InsertSysMetric(ctx context.Context, m *model.SysMetric) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO sys_metrics (
		ts, cpu_pct, mem_rss_mb, goroutines, disk_free_gb, db_size_mb,
		probe_queue_depth, probe_success_rate, schedule_lag_ms, nic_errors, uptime_sec
	) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		m.TS, m.CPUPct, m.MemRSSMB, m.Goroutines, m.DiskFreeGB, m.DBSizeMB,
		m.ProbeQueueDepth, m.ProbeSuccessRate, m.ScheduleLagMs, m.NICErrors, m.UptimeSec)
	if err != nil {
		return err
	}
	m.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) QuerySysMetrics(ctx context.Context, fromMs, toMs int64, limit int) ([]model.SysMetric, error) {
	if limit <= 0 {
		limit = 500
	}
	const cols = `id, ts, cpu_pct, mem_rss_mb, goroutines, disk_free_gb, db_size_mb,
		probe_queue_depth, probe_success_rate, schedule_lag_ms, nic_errors, uptime_sec`
	rows, err := s.readDB.QueryContext(ctx, `SELECT `+cols+` FROM (
		SELECT `+cols+` FROM sys_metrics WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?
	) ORDER BY ts ASC`, fromMs, toMs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.SysMetric, 0)
	for rows.Next() {
		var m model.SysMetric
		if err := rows.Scan(&m.ID, &m.TS, &m.CPUPct, &m.MemRSSMB, &m.Goroutines, &m.DiskFreeGB, &m.DBSizeMB,
			&m.ProbeQueueDepth, &m.ProbeSuccessRate, &m.ScheduleLagMs, &m.NICErrors, &m.UptimeSec); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) PruneExpiredData(ctx context.Context, policy model.RetentionPolicy, nowMs int64) (int64, error) {
	const dayMs = int64(24 * time.Hour / time.Millisecond)
	var total int64

	del := func(query string, args ...any) error {
		res, err := s.db.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		total += n
		return nil
	}

	if policy.RawDays > 0 {
		cutoff := nowMs - int64(policy.RawDays)*dayMs
		for _, tbl := range []string{"icmp_metrics", "tcp_metrics", "dns_metrics", "http_metrics", "sys_metrics", "snmp_device_samples", "snmp_interface_samples"} {
			if err := del(`DELETE FROM `+tbl+` WHERE ts < ?`, cutoff); err != nil {
				return total, err
			}
		}
	}
	if policy.Rollup1mDays > 0 {
		if err := del(`DELETE FROM metrics_rollup WHERE granularity = '1m' AND bucket_ts < ?`, nowMs-int64(policy.Rollup1mDays)*dayMs); err != nil {
			return total, err
		}
	}
	if policy.Rollup5mDays > 0 {
		if err := del(`DELETE FROM metrics_rollup WHERE granularity = '5m' AND bucket_ts < ?`, nowMs-int64(policy.Rollup5mDays)*dayMs); err != nil {
			return total, err
		}
	}
	if policy.Rollup1hDays > 0 {
		if err := del(`DELETE FROM metrics_rollup WHERE granularity = '1h' AND bucket_ts < ?`, nowMs-int64(policy.Rollup1hDays)*dayMs); err != nil {
			return total, err
		}
	}
	if policy.Rollup1dDays > 0 {
		if err := del(`DELETE FROM metrics_rollup WHERE granularity = '1d' AND bucket_ts < ?`, nowMs-int64(policy.Rollup1dDays)*dayMs); err != nil {
			return total, err
		}
	}
	if policy.IncidentsDays > 0 {
		cutoff := nowMs - int64(policy.IncidentsDays)*dayMs
		if err := del(`DELETE FROM incidents WHERE status = 'resolved' AND started_at < ?`, cutoff); err != nil {
			return total, err
		}
		if err := del(`DELETE FROM route_traces WHERE ts < ?`, cutoff); err != nil {
			return total, err
		}
		if err := del(`DELETE FROM alert_deliveries WHERE status != 'pending_retry' AND triggered_at < ?`, cutoff); err != nil {
			return total, err
		}
	}
	return total, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullFloat(f *float64) sql.NullFloat64 {
	if f == nil {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: *f, Valid: true}
}

func ptrFloat(nf sql.NullFloat64) *float64 {
	if !nf.Valid {
		return nil
	}
	v := nf.Float64
	return &v
}
