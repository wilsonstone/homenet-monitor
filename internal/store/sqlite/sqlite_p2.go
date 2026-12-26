package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"homenet-monitor/internal/model"
)

// --- Phase 2: Route Traces (MTR / Traceroute) ---

const traceCols = `id, target_id, target_name, address, resolved_ip, ip_version, protocol, trigger_type, ts,
	total_hops, reached, dest_avg_ms, dest_loss_rate, path_signature, path_changed, hops_json, analysis_json, error_msg`

func scanRouteTrace(sc interface{ Scan(...any) error }) (model.RouteTrace, error) {
	var tr model.RouteTrace
	var reached, changed int
	var destAvg sql.NullFloat64
	var hopsJSON, anaJSON string
	err := sc.Scan(
		&tr.ID, &tr.TargetID, &tr.TargetName, &tr.Address, &tr.ResolvedIP, &tr.IPVersion, &tr.Protocol, &tr.TriggerType, &tr.TS,
		&tr.TotalHops, &reached, &destAvg, &tr.DestLossRate, &tr.PathSignature, &changed, &hopsJSON, &anaJSON, &tr.ErrorMsg,
	)
	if err != nil {
		return tr, err
	}
	tr.Reached = reached == 1
	tr.PathChanged = changed == 1
	tr.DestAvgMs = ptrFloat(destAvg)
	_ = json.Unmarshal([]byte(hopsJSON), &tr.Hops)
	_ = json.Unmarshal([]byte(anaJSON), &tr.Analysis)
	if tr.Hops == nil {
		tr.Hops = []model.TraceHop{}
	}
	if tr.Analysis.ASNPath == nil {
		tr.Analysis.ASNPath = []string{}
	}
	if tr.Analysis.Reasons == nil {
		tr.Analysis.Reasons = []string{}
	}
	if tr.Analysis.CounterEvidence == nil {
		tr.Analysis.CounterEvidence = []string{}
	}
	return tr, nil
}

func (s *SQLiteStore) InsertRouteTrace(ctx context.Context, tr *model.RouteTrace) error {
	hopsJSON, _ := json.Marshal(tr.Hops)
	anaJSON, _ := json.Marshal(tr.Analysis)
	res, err := s.db.ExecContext(ctx, `INSERT INTO route_traces (
		target_id, target_name, address, resolved_ip, ip_version, protocol, trigger_type, ts,
		total_hops, reached, dest_avg_ms, dest_loss_rate, path_signature, path_changed, hops_json, analysis_json, error_msg
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		tr.TargetID, tr.TargetName, tr.Address, tr.ResolvedIP, tr.IPVersion, tr.Protocol, tr.TriggerType, tr.TS,
		tr.TotalHops, boolInt(tr.Reached), nullFloat(tr.DestAvgMs), tr.DestLossRate, tr.PathSignature, boolInt(tr.PathChanged),
		string(hopsJSON), string(anaJSON), tr.ErrorMsg,
	)
	if err != nil {
		return err
	}
	tr.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) GetRouteTrace(ctx context.Context, id int64) (*model.RouteTrace, error) {
	row := s.readDB.QueryRowContext(ctx, `SELECT `+traceCols+` FROM route_traces WHERE id = ?`, id)
	tr, err := scanRouteTrace(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &tr, nil
}

func (s *SQLiteStore) ListRouteTraces(ctx context.Context, targetID int64, address string, limit int) ([]model.RouteTrace, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := make([]string, 0, 2)
	args := make([]any, 0, 3)
	if targetID > 0 {
		where = append(where, "target_id = ?")
		args = append(args, targetID)
	}
	if strings.TrimSpace(address) != "" {
		where = append(where, "address = ?")
		args = append(args, strings.TrimSpace(address))
	}
	q := `SELECT ` + traceCols + ` FROM route_traces`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY ts DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.RouteTrace, 0)
	for rows.Next() {
		tr, err := scanRouteTrace(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tr)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LatestRouteTraceFor(ctx context.Context, targetID int64, address, ipVer, proto string) (*model.RouteTrace, error) {
	var row *sql.Row
	if targetID > 0 {
		row = s.readDB.QueryRowContext(ctx, `SELECT `+traceCols+` FROM route_traces WHERE target_id = ? AND ip_version = ? AND protocol = ? ORDER BY ts DESC LIMIT 1`,
			targetID, ipVer, proto)
	} else {
		row = s.readDB.QueryRowContext(ctx, `SELECT `+traceCols+` FROM route_traces WHERE address = ? AND ip_version = ? AND protocol = ? ORDER BY ts DESC LIMIT 1`,
			address, ipVer, proto)
	}
	tr, err := scanRouteTrace(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &tr, nil
}

// --- Phase 2: Incident Forensics ---

func (s *SQLiteStore) UpsertIncidentForensics(ctx context.Context, f *model.IncidentForensics) error {
	gwJSON, _ := json.Marshal(f.GatewayStatus)
	sysJSON, _ := json.Marshal(f.SystemSnapshot)
	nicJSON, _ := json.Marshal(f.NICSnapshot)
	rtJSON, _ := json.Marshal(f.RouteTable)
	dnsJSON, _ := json.Marshal(f.DNSChecks)
	mtrJSON, _ := json.Marshal(f.MTRTraces)
	preJSON, _ := json.Marshal(f.PreMetrics)
	durJSON, _ := json.Marshal(f.DuringMetrics)
	postJSON, _ := json.Marshal(f.PostMetrics)

	var postAt sql.NullInt64
	if f.PostCapturedAt != nil {
		postAt = sql.NullInt64{Int64: *f.PostCapturedAt, Valid: true}
	}

	_, err := s.db.ExecContext(ctx, `INSERT INTO incident_forensics (
		incident_id, event_code, captured_at, post_captured_at,
		gateway_status_json, system_snapshot_json, nic_snapshot_json, route_table_json,
		dns_checks_json, mtr_traces_json, ipv4_ok, ipv6_ok,
		pre_metrics_json, during_metrics_json, post_metrics_json
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(incident_id) DO UPDATE SET
		post_captured_at=excluded.post_captured_at,
		during_metrics_json=excluded.during_metrics_json,
		post_metrics_json=excluded.post_metrics_json,
		mtr_traces_json=excluded.mtr_traces_json`,
		f.IncidentID, f.EventCode, f.CapturedAt, postAt,
		string(gwJSON), string(sysJSON), string(nicJSON), string(rtJSON),
		string(dnsJSON), string(mtrJSON), boolInt(f.IPv4OK), boolInt(f.IPv6OK),
		string(preJSON), string(durJSON), string(postJSON),
	)
	return err
}

func (s *SQLiteStore) GetIncidentForensics(ctx context.Context, incidentID int64) (*model.IncidentForensics, error) {
	var f model.IncidentForensics
	var postAt sql.NullInt64
	var gwJSON, sysJSON, nicJSON, rtJSON, dnsJSON, mtrJSON, preJSON, durJSON, postJSON string
	var v4, v6 int
	err := s.readDB.QueryRowContext(ctx, `SELECT id, incident_id, event_code, captured_at, post_captured_at,
		gateway_status_json, system_snapshot_json, nic_snapshot_json, route_table_json,
		dns_checks_json, mtr_traces_json, ipv4_ok, ipv6_ok,
		pre_metrics_json, during_metrics_json, post_metrics_json
		FROM incident_forensics WHERE incident_id = ?`, incidentID).Scan(
		&f.ID, &f.IncidentID, &f.EventCode, &f.CapturedAt, &postAt,
		&gwJSON, &sysJSON, &nicJSON, &rtJSON, &dnsJSON, &mtrJSON, &v4, &v6,
		&preJSON, &durJSON, &postJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if postAt.Valid {
		v := postAt.Int64
		f.PostCapturedAt = &v
	}
	f.IPv4OK = v4 == 1
	f.IPv6OK = v6 == 1
	_ = json.Unmarshal([]byte(gwJSON), &f.GatewayStatus)
	_ = json.Unmarshal([]byte(sysJSON), &f.SystemSnapshot)
	_ = json.Unmarshal([]byte(nicJSON), &f.NICSnapshot)
	_ = json.Unmarshal([]byte(rtJSON), &f.RouteTable)
	_ = json.Unmarshal([]byte(dnsJSON), &f.DNSChecks)
	_ = json.Unmarshal([]byte(mtrJSON), &f.MTRTraces)
	_ = json.Unmarshal([]byte(preJSON), &f.PreMetrics)
	_ = json.Unmarshal([]byte(durJSON), &f.DuringMetrics)
	_ = json.Unmarshal([]byte(postJSON), &f.PostMetrics)
	f.PreMetricsCount = len(f.PreMetrics)
	f.DuringCount = len(f.DuringMetrics)
	f.PostMetricsCount = len(f.PostMetrics)
	return &f, nil
}

func (s *SQLiteStore) HasIncidentForensics(ctx context.Context, incidentIDs []int64) (map[int64]bool, error) {
	out := make(map[int64]bool)
	if len(incidentIDs) == 0 {
		return out, nil
	}
	ph := make([]string, len(incidentIDs))
	args := make([]any, len(incidentIDs))
	for i, id := range incidentIDs {
		ph[i] = "?"
		args[i] = id
	}
	rows, err := s.readDB.QueryContext(ctx, fmt.Sprintf(`SELECT incident_id FROM incident_forensics WHERE incident_id IN (%s)`, strings.Join(ph, ",")), args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}
	return out, rows.Err()
}

// --- Phase 2: Alert Channels, Rules & Deliveries ---

func (s *SQLiteStore) ListAlertChannels(ctx context.Context) ([]model.AlertChannel, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT id, name, channel_type, enabled, config_json, created_at, updated_at FROM alert_channels ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.AlertChannel, 0)
	for rows.Next() {
		var ch model.AlertChannel
		var en int
		var cfgJSON string
		if err := rows.Scan(&ch.ID, &ch.Name, &ch.ChannelType, &en, &cfgJSON, &ch.CreatedAt, &ch.UpdatedAt); err != nil {
			return nil, err
		}
		ch.Enabled = en == 1
		ch.Config = map[string]string{}
		_ = json.Unmarshal([]byte(cfgJSON), &ch.Config)
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetAlertChannel(ctx context.Context, id int64) (*model.AlertChannel, error) {
	var ch model.AlertChannel
	var en int
	var cfgJSON string
	err := s.readDB.QueryRowContext(ctx, `SELECT id, name, channel_type, enabled, config_json, created_at, updated_at FROM alert_channels WHERE id = ?`, id).
		Scan(&ch.ID, &ch.Name, &ch.ChannelType, &en, &cfgJSON, &ch.CreatedAt, &ch.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ch.Enabled = en == 1
	ch.Config = map[string]string{}
	_ = json.Unmarshal([]byte(cfgJSON), &ch.Config)
	return &ch, nil
}

func (s *SQLiteStore) CreateAlertChannel(ctx context.Context, ch *model.AlertChannel) error {
	now := time.Now().Unix()
	cfgJSON, _ := json.Marshal(ch.Config)
	res, err := s.db.ExecContext(ctx, `INSERT INTO alert_channels (name, channel_type, enabled, config_json, created_at, updated_at) VALUES (?,?,?,?,?,?)`,
		ch.Name, ch.ChannelType, boolInt(ch.Enabled), string(cfgJSON), now, now)
	if err != nil {
		return err
	}
	ch.ID, _ = res.LastInsertId()
	ch.CreatedAt = now
	ch.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateAlertChannel(ctx context.Context, ch *model.AlertChannel) error {
	now := time.Now().Unix()
	cfgJSON, _ := json.Marshal(ch.Config)
	_, err := s.db.ExecContext(ctx, `UPDATE alert_channels SET name=?, channel_type=?, enabled=?, config_json=?, updated_at=? WHERE id=?`,
		ch.Name, ch.ChannelType, boolInt(ch.Enabled), string(cfgJSON), now, ch.ID)
	if err == nil {
		ch.UpdatedAt = now
	}
	return err
}

func (s *SQLiteStore) DeleteAlertChannel(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
	return err
}

func (s *SQLiteStore) ListAlertRules(ctx context.Context) ([]model.AlertRule, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT id, rule_key, name, description, severity, enabled, threshold_value, threshold_extra,
		cooldown_sec, notify_on_recovery, silenced_until, maint_window_start, maint_window_end, updated_at
		FROM alert_rules ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.AlertRule, 0)
	for rows.Next() {
		var r model.AlertRule
		var en, rec int
		if err := rows.Scan(&r.ID, &r.RuleKey, &r.Name, &r.Description, &r.Severity, &en, &r.ThresholdValue, &r.ThresholdExtra,
			&r.CooldownSec, &rec, &r.SilencedUntil, &r.MaintWindowStart, &r.MaintWindowEnd, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en == 1
		r.NotifyOnRecovery = rec == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertAlertRule(ctx context.Context, r *model.AlertRule) error {
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `INSERT INTO alert_rules (
		rule_key, name, description, severity, enabled, threshold_value, threshold_extra,
		cooldown_sec, notify_on_recovery, silenced_until, maint_window_start, maint_window_end, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(rule_key) DO UPDATE SET
		name=excluded.name, description=excluded.description, severity=excluded.severity,
		enabled=excluded.enabled, threshold_value=excluded.threshold_value, threshold_extra=excluded.threshold_extra,
		cooldown_sec=excluded.cooldown_sec, notify_on_recovery=excluded.notify_on_recovery,
		silenced_until=excluded.silenced_until, maint_window_start=excluded.maint_window_start,
		maint_window_end=excluded.maint_window_end, updated_at=excluded.updated_at`,
		r.RuleKey, r.Name, r.Description, r.Severity, boolInt(r.Enabled), r.ThresholdValue, r.ThresholdExtra,
		r.CooldownSec, boolInt(r.NotifyOnRecovery), r.SilencedUntil, r.MaintWindowStart, r.MaintWindowEnd, now,
	)
	if err == nil {
		r.UpdatedAt = now
	}
	return err
}

func (s *SQLiteStore) InsertAlertDelivery(ctx context.Context, d *model.AlertDelivery) error {
	var deliv sql.NullInt64
	if d.DeliveredAt != nil {
		deliv = sql.NullInt64{Int64: *d.DeliveredAt, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO alert_deliveries (
		event_code, rule_key, channel_id, channel_name, channel_type, severity, title, message,
		is_recovery, is_replayed, status, retry_count, next_retry_at, last_error, triggered_at, delivered_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.EventCode, d.RuleKey, d.ChannelID, d.ChannelName, d.ChannelType, d.Severity, d.Title, d.Message,
		boolInt(d.IsRecovery), boolInt(d.IsReplayed), d.Status, d.RetryCount, d.NextRetryAt, d.LastError, d.TriggeredAt, deliv,
	)
	if err != nil {
		return err
	}
	d.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) UpdateAlertDelivery(ctx context.Context, d *model.AlertDelivery) error {
	var deliv sql.NullInt64
	if d.DeliveredAt != nil {
		deliv = sql.NullInt64{Int64: *d.DeliveredAt, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE alert_deliveries SET
		is_replayed=?, status=?, retry_count=?, next_retry_at=?, last_error=?, delivered_at=? WHERE id=?`,
		boolInt(d.IsReplayed), d.Status, d.RetryCount, d.NextRetryAt, d.LastError, deliv, d.ID,
	)
	return err
}

func scanDelivery(sc interface{ Scan(...any) error }) (model.AlertDelivery, error) {
	var d model.AlertDelivery
	var isRec, isRep int
	var deliv sql.NullInt64
	err := sc.Scan(&d.ID, &d.EventCode, &d.RuleKey, &d.ChannelID, &d.ChannelName, &d.ChannelType, &d.Severity,
		&d.Title, &d.Message, &isRec, &isRep, &d.Status, &d.RetryCount, &d.NextRetryAt, &d.LastError, &d.TriggeredAt, &deliv)
	if err != nil {
		return d, err
	}
	d.IsRecovery = isRec == 1
	d.IsReplayed = isRep == 1
	if deliv.Valid {
		v := deliv.Int64
		d.DeliveredAt = &v
	}
	return d, nil
}

func (s *SQLiteStore) ListAlertDeliveries(ctx context.Context, status string, limit int) ([]model.AlertDelivery, error) {
	if limit <= 0 || limit > 300 {
		limit = 100
	}
	q := `SELECT id, event_code, rule_key, channel_id, channel_name, channel_type, severity, title, message,
		is_recovery, is_replayed, status, retry_count, next_retry_at, last_error, triggered_at, delivered_at
		FROM alert_deliveries`
	args := make([]any, 0, 2)
	if status != "" && status != "all" {
		q += " WHERE status = ?"
		args = append(args, status)
	}
	q += " ORDER BY triggered_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.AlertDelivery, 0)
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListPendingRetryDeliveries(ctx context.Context, nowMs int64, limit int) ([]model.AlertDelivery, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.readDB.QueryContext(ctx, `SELECT id, event_code, rule_key, channel_id, channel_name, channel_type, severity, title, message,
		is_recovery, is_replayed, status, retry_count, next_retry_at, last_error, triggered_at, delivered_at
		FROM alert_deliveries WHERE status = 'pending_retry' AND next_retry_at <= ? ORDER BY triggered_at ASC LIMIT ?`, nowMs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.AlertDelivery, 0)
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
