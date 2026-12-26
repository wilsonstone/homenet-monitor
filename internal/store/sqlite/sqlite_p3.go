package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"homenet-monitor/internal/model"
)

// --- Phase 3: Speedtest & Bufferbloat ---

func (s *SQLiteStore) InsertSpeedtestResult(ctx context.Context, r *model.SpeedtestResult) error {
	if r.TS == 0 {
		r.TS = time.Now().UnixMilli()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO speedtest_results(
			ts, trigger_type, provider, server_name, download_mbps, upload_mbps,
			idle_rtt_ms, down_loaded_rtt_ms, up_loaded_rtt_ms, bidi_loaded_rtt_ms,
			down_delta_ms, up_delta_ms, bidi_delta_ms, jitter_ms, loss_pct,
			down_compliance_pct, up_compliance_pct, bytes_used, period_tag,
			is_bufferbloat, bufferbloat_grade, grade_standard_note, sqm_recommendation,
			deferred_reason, error_msg
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	`,
		r.TS, r.TriggerType, r.Provider, r.ServerName, r.DownloadMbps, r.UploadMbps,
		r.IdleRTTMs, r.DownLoadedRTTMs, r.UpLoadedRTTMs, r.BidiLoadedRTTMs,
		r.DownDeltaMs, r.UpDeltaMs, r.BidiDeltaMs, r.JitterMs, r.LossPct,
		r.DownCompliancePct, r.UpCompliancePct, r.BytesUsed, r.PeriodTag,
		boolInt(r.IsBufferbloat), r.BufferbloatGrade, r.GradeStandardNote, r.SQMRecommendation,
		r.DeferredReason, r.ErrorMsg,
	)
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) ListSpeedtestResults(ctx context.Context, fromMs, toMs int64, limit int) ([]model.SpeedtestResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, ts, trigger_type, provider, server_name, download_mbps, upload_mbps,
		idle_rtt_ms, down_loaded_rtt_ms, up_loaded_rtt_ms, bidi_loaded_rtt_ms,
		down_delta_ms, up_delta_ms, bidi_delta_ms, jitter_ms, loss_pct,
		down_compliance_pct, up_compliance_pct, bytes_used, period_tag,
		is_bufferbloat, bufferbloat_grade, grade_standard_note, sqm_recommendation,
		deferred_reason, error_msg
		FROM speedtest_results WHERE 1=1`
	var args []any
	if fromMs > 0 {
		q += ` AND ts >= ?`
		args = append(args, fromMs)
	}
	if toMs > 0 {
		q += ` AND ts <= ?`
		args = append(args, toMs)
	}
	q += ` ORDER BY ts DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.SpeedtestResult, 0)
	for rows.Next() {
		var r model.SpeedtestResult
		var isBB int
		var idle, dLoad, uLoad, bLoad, dDelta, uDelta, bDelta, jit, dComp, uComp sql.NullFloat64
		if err := rows.Scan(
			&r.ID, &r.TS, &r.TriggerType, &r.Provider, &r.ServerName, &r.DownloadMbps, &r.UploadMbps,
			&idle, &dLoad, &uLoad, &bLoad,
			&dDelta, &uDelta, &bDelta, &jit, &r.LossPct,
			&dComp, &uComp, &r.BytesUsed, &r.PeriodTag,
			&isBB, &r.BufferbloatGrade, &r.GradeStandardNote, &r.SQMRecommendation,
			&r.DeferredReason, &r.ErrorMsg,
		); err != nil {
			return nil, err
		}
		r.IsBufferbloat = isBB != 0
		r.IdleRTTMs = ptrFloat(idle)
		r.DownLoadedRTTMs = ptrFloat(dLoad)
		r.UpLoadedRTTMs = ptrFloat(uLoad)
		r.BidiLoadedRTTMs = ptrFloat(bLoad)
		r.DownDeltaMs = ptrFloat(dDelta)
		r.UpDeltaMs = ptrFloat(uDelta)
		r.BidiDeltaMs = ptrFloat(bDelta)
		r.JitterMs = ptrFloat(jit)
		r.DownCompliancePct = ptrFloat(dComp)
		r.UpCompliancePct = ptrFloat(uComp)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DailySpeedtestBytes(ctx context.Context, dayStartMs int64) (int64, error) {
	var total sql.NullInt64
	err := s.readDB.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes_used), 0) FROM speedtest_results WHERE ts >= ?`, dayStartMs).Scan(&total)
	return total.Int64, err
}

// --- Phase 3: SNMP Devices & Samples ---

func (s *SQLiteStore) ListSNMPDevices(ctx context.Context) ([]model.SNMPDevice, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, name, host, port, device_type, version, community_enc,
			v3_username, v3_security, v3_auth_proto, v3_auth_pass_enc, v3_priv_proto, v3_priv_pass_enc,
			poll_interval_sec, wan_interface, enabled, sys_descr, sys_name, last_polled_at, last_error, created_at, updated_at
		FROM snmp_devices ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.SNMPDevice, 0)
	for rows.Next() {
		d, err := scanSNMPDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetSNMPDevice(ctx context.Context, id int64) (*model.SNMPDevice, error) {
	row := s.readDB.QueryRowContext(ctx, `
		SELECT id, name, host, port, device_type, version, community_enc,
			v3_username, v3_security, v3_auth_proto, v3_auth_pass_enc, v3_priv_proto, v3_priv_pass_enc,
			poll_interval_sec, wan_interface, enabled, sys_descr, sys_name, last_polled_at, last_error, created_at, updated_at
		FROM snmp_devices WHERE id = ?
	`, id)
	d, err := scanSNMPDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func scanSNMPDevice(sc interface{ Scan(...any) error }) (model.SNMPDevice, error) {
	var d model.SNMPDevice
	var en int
	err := sc.Scan(
		&d.ID, &d.Name, &d.Host, &d.Port, &d.DeviceType, &d.Version, &d.Community,
		&d.V3Username, &d.V3Security, &d.V3AuthProto, &d.V3AuthPass, &d.V3PrivProto, &d.V3PrivPass,
		&d.PollIntervalS, &d.WANInterface, &en, &d.SysDescr, &d.SysName, &d.LastPolledAt, &d.LastError, &d.CreatedAt, &d.UpdatedAt,
	)
	d.Enabled = en != 0
	return d, err
}

func (s *SQLiteStore) CreateSNMPDevice(ctx context.Context, d *model.SNMPDevice) error {
	now := time.Now().UnixMilli()
	d.CreatedAt = now
	d.UpdatedAt = now
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO snmp_devices(
			name, host, port, device_type, version, community_enc,
			v3_username, v3_security, v3_auth_proto, v3_auth_pass_enc, v3_priv_proto, v3_priv_pass_enc,
			poll_interval_sec, wan_interface, enabled, sys_descr, sys_name, last_polled_at, last_error, created_at, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	`,
		d.Name, d.Host, d.Port, d.DeviceType, d.Version, d.Community,
		d.V3Username, d.V3Security, d.V3AuthProto, d.V3AuthPass, d.V3PrivProto, d.V3PrivPass,
		d.PollIntervalS, d.WANInterface, boolInt(d.Enabled), d.SysDescr, d.SysName, d.LastPolledAt, d.LastError, d.CreatedAt, d.UpdatedAt,
	)
	if err != nil {
		return err
	}
	d.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) UpdateSNMPDevice(ctx context.Context, d *model.SNMPDevice) error {
	d.UpdatedAt = time.Now().UnixMilli()
	_, err := s.db.ExecContext(ctx, `
		UPDATE snmp_devices SET
			name=?, host=?, port=?, device_type=?, version=?, community_enc=?,
			v3_username=?, v3_security=?, v3_auth_proto=?, v3_auth_pass_enc=?, v3_priv_proto=?, v3_priv_pass_enc=?,
			poll_interval_sec=?, wan_interface=?, enabled=?, updated_at=?
		WHERE id=?
	`,
		d.Name, d.Host, d.Port, d.DeviceType, d.Version, d.Community,
		d.V3Username, d.V3Security, d.V3AuthProto, d.V3AuthPass, d.V3PrivProto, d.V3PrivPass,
		d.PollIntervalS, d.WANInterface, boolInt(d.Enabled), d.UpdatedAt, d.ID,
	)
	return err
}

func (s *SQLiteStore) UpdateSNMPDeviceStatus(ctx context.Context, id int64, sysDescr, sysName string, polledAt int64, lastErr string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE snmp_devices SET
			sys_descr = CASE WHEN ? != '' THEN ? ELSE sys_descr END,
			sys_name = CASE WHEN ? != '' THEN ? ELSE sys_name END,
			last_polled_at = ?, last_error = ?
		WHERE id = ?
	`, sysDescr, sysDescr, sysName, sysName, polledAt, lastErr, id)
	return err
}

func (s *SQLiteStore) DeleteSNMPDevice(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM snmp_devices WHERE id = ?`, id)
	return err
}

func (s *SQLiteStore) InsertSNMPDeviceSample(ctx context.Context, sample *model.SNMPDeviceSample) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO snmp_device_samples(device_id, ts, cpu_pct, mem_pct, uptime_sec, wan_ip)
		VALUES (?,?,?,?,?,?)
	`, sample.DeviceID, sample.TS, sample.CPUPct, sample.MemPct, sample.UptimeSec, sample.WANIP)
	if err != nil {
		return err
	}
	sample.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) QuerySNMPDeviceSamples(ctx context.Context, deviceID int64, fromMs, toMs int64, limit int) ([]model.SNMPDeviceSample, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	q := `SELECT id, device_id, ts, cpu_pct, mem_pct, uptime_sec, wan_ip FROM snmp_device_samples WHERE ts >= ? AND ts <= ?`
	args := []any{fromMs, toMs}
	if deviceID > 0 {
		q += ` AND device_id = ?`
		args = append(args, deviceID)
	}
	q += ` ORDER BY ts DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.SNMPDeviceSample, 0)
	for rows.Next() {
		var m model.SNMPDeviceSample
		var cpu, mem sql.NullFloat64
		if err := rows.Scan(&m.ID, &m.DeviceID, &m.TS, &cpu, &mem, &m.UptimeSec, &m.WANIP); err != nil {
			return nil, err
		}
		m.CPUPct = ptrFloat(cpu)
		m.MemPct = ptrFloat(mem)
		out = append(out, m)
	}
	// Reverse to ascending time order
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LatestSNMPDeviceSample(ctx context.Context, deviceID int64) (*model.SNMPDeviceSample, error) {
	var m model.SNMPDeviceSample
	var cpu, mem sql.NullFloat64
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, device_id, ts, cpu_pct, mem_pct, uptime_sec, wan_ip
		FROM snmp_device_samples WHERE device_id = ? ORDER BY ts DESC LIMIT 1
	`, deviceID).Scan(&m.ID, &m.DeviceID, &m.TS, &cpu, &mem, &m.UptimeSec, &m.WANIP)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.CPUPct = ptrFloat(cpu)
	m.MemPct = ptrFloat(mem)
	return &m, nil
}

func (s *SQLiteStore) InsertSNMPInterfaceSamples(ctx context.Context, rows []model.SNMPInterfaceSample) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO snmp_interface_samples(
			device_id, ts, if_index, if_name, role, oper_status, speed_mbps,
			in_octets, out_octets, is_64bit, rx_mbps, tx_mbps,
			in_errors, out_errors, in_discards, out_discards, counter_event
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx,
			r.DeviceID, r.TS, r.IfIndex, r.IfName, r.Role, r.OperStatus, int64(r.SpeedMbps),
			int64(r.InOctets), int64(r.OutOctets), boolInt(r.Is64Bit), r.RxMbps, r.TxMbps,
			int64(r.InErrors), int64(r.OutErrors), int64(r.InDiscards), int64(r.OutDiscards), r.CounterEvent,
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) QuerySNMPInterfaceSamples(ctx context.Context, deviceID int64, role string, fromMs, toMs int64, limit int) ([]model.SNMPInterfaceSample, error) {
	if limit <= 0 || limit > 4000 {
		limit = 1000
	}
	q := `SELECT id, device_id, ts, if_index, if_name, role, oper_status, speed_mbps,
		in_octets, out_octets, is_64bit, rx_mbps, tx_mbps,
		in_errors, out_errors, in_discards, out_discards, counter_event
		FROM snmp_interface_samples WHERE ts >= ? AND ts <= ?`
	args := []any{fromMs, toMs}
	if deviceID > 0 {
		q += ` AND device_id = ?`
		args = append(args, deviceID)
	}
	if role != "" && role != "all" {
		q += ` AND role = ?`
		args = append(args, role)
	}
	q += ` ORDER BY ts DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.SNMPInterfaceSample, 0)
	for rows.Next() {
		r, err := scanSNMPInterfaceSample(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

func scanSNMPInterfaceSample(sc interface{ Scan(...any) error }) (model.SNMPInterfaceSample, error) {
	var r model.SNMPInterfaceSample
	var sp, inO, outO, inE, outE, inD, outD int64
	var is64 int
	err := sc.Scan(
		&r.ID, &r.DeviceID, &r.TS, &r.IfIndex, &r.IfName, &r.Role, &r.OperStatus, &sp,
		&inO, &outO, &is64, &r.RxMbps, &r.TxMbps,
		&inE, &outE, &inD, &outD, &r.CounterEvent,
	)
	r.SpeedMbps = uint64(max(sp, 0))
	r.InOctets = uint64(max(inO, 0))
	r.OutOctets = uint64(max(outO, 0))
	r.InErrors = uint64(max(inE, 0))
	r.OutErrors = uint64(max(outE, 0))
	r.InDiscards = uint64(max(inD, 0))
	r.OutDiscards = uint64(max(outD, 0))
	r.Is64Bit = is64 != 0
	return r, err
}

func (s *SQLiteStore) LatestSNMPInterfaces(ctx context.Context, deviceID int64) ([]model.SNMPInterfaceSample, error) {
	var maxTS sql.NullInt64
	if err := s.readDB.QueryRowContext(ctx, `SELECT MAX(ts) FROM snmp_interface_samples WHERE device_id = ?`, deviceID).Scan(&maxTS); err != nil || !maxTS.Valid {
		return []model.SNMPInterfaceSample{}, err
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, device_id, ts, if_index, if_name, role, oper_status, speed_mbps,
			in_octets, out_octets, is_64bit, rx_mbps, tx_mbps,
			in_errors, out_errors, in_discards, out_discards, counter_event
		FROM snmp_interface_samples WHERE device_id = ? AND ts = ? ORDER BY
			CASE role WHEN 'wan' THEN 0 WHEN 'lan' THEN 1 ELSE 2 END, if_name ASC
	`, deviceID, maxTS.Int64)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.SNMPInterfaceSample, 0)
	for rows.Next() {
		r, err := scanSNMPInterfaceSample(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LatestWANInterfaceSample(ctx context.Context) (*model.SNMPInterfaceSample, error) {
	row := s.readDB.QueryRowContext(ctx, `
		SELECT id, device_id, ts, if_index, if_name, role, oper_status, speed_mbps,
			in_octets, out_octets, is_64bit, rx_mbps, tx_mbps,
			in_errors, out_errors, in_discards, out_discards, counter_event
		FROM snmp_interface_samples WHERE role = 'wan' ORDER BY ts DESC LIMIT 1
	`)
	r, err := scanSNMPInterfaceSample(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// --- Phase 3: Public IP & CGNAT History ---

func (s *SQLiteStore) InsertPublicIPRecord(ctx context.Context, rec *model.PublicIPRecord) error {
	if rec.TS == 0 {
		rec.TS = time.Now().UnixMilli()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO public_ip_history(
			ts, ipv4, ipv6, asn, isp, geo, router_wan_ip,
			cgnat_status, cgnat_reason, ipv4_changed, ipv6_changed, query_sources
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
	`,
		rec.TS, rec.IPv4, rec.IPv6, rec.ASN, rec.ISP, rec.Geo, rec.RouterWANIP,
		rec.CGNATStatus, rec.CGNATReason, boolInt(rec.IPv4Changed), boolInt(rec.IPv6Changed), rec.QuerySources,
	)
	if err != nil {
		return err
	}
	rec.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) LatestPublicIPRecord(ctx context.Context) (*model.PublicIPRecord, error) {
	list, err := s.ListPublicIPHistory(ctx, 1)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

func (s *SQLiteStore) ListPublicIPHistory(ctx context.Context, limit int) ([]model.PublicIPRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, ts, ipv4, ipv6, asn, isp, geo, router_wan_ip,
			cgnat_status, cgnat_reason, ipv4_changed, ipv6_changed, query_sources
		FROM public_ip_history ORDER BY ts DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.PublicIPRecord, 0)
	for rows.Next() {
		var r model.PublicIPRecord
		var v4c, v6c int
		if err := rows.Scan(
			&r.ID, &r.TS, &r.IPv4, &r.IPv6, &r.ASN, &r.ISP, &r.Geo, &r.RouterWANIP,
			&r.CGNATStatus, &r.CGNATReason, &v4c, &v6c, &r.QuerySources,
		); err != nil {
			return nil, err
		}
		r.IPv4Changed = v4c != 0
		r.IPv6Changed = v6c != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Phase 3: Quality Reports ---

func (s *SQLiteStore) InsertQualityReport(ctx context.Context, rep *model.QualityReport) error {
	if rep.GeneratedAt == 0 {
		rep.GeneratedAt = time.Now().UnixMilli()
	}
	raw, _ := json.Marshal(rep.Data)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO quality_reports(report_code, report_type, title, from_ms, to_ms, generated_at, data_json)
		VALUES (?,?,?,?,?,?,?)
	`, rep.ReportCode, rep.ReportType, rep.Title, rep.FromMs, rep.ToMs, rep.GeneratedAt, string(raw))
	if err != nil {
		return err
	}
	rep.ID, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) GetQualityReport(ctx context.Context, id int64) (*model.QualityReport, error) {
	var rep model.QualityReport
	var raw string
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, report_code, report_type, title, from_ms, to_ms, generated_at, data_json
		FROM quality_reports WHERE id = ?
	`, id).Scan(&rep.ID, &rep.ReportCode, &rep.ReportType, &rep.Title, &rep.FromMs, &rep.ToMs, &rep.GeneratedAt, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(raw), &rep.Data)
	return &rep, nil
}

func (s *SQLiteStore) ListQualityReports(ctx context.Context, reportType string, limit int) ([]model.QualityReport, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT id, report_code, report_type, title, from_ms, to_ms, generated_at, data_json FROM quality_reports WHERE 1=1`
	var args []any
	if reportType != "" && reportType != "all" {
		q += ` AND report_type = ?`
		args = append(args, reportType)
	}
	q += ` ORDER BY generated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.QualityReport, 0)
	for rows.Next() {
		var rep model.QualityReport
		var raw string
		if err := rows.Scan(&rep.ID, &rep.ReportCode, &rep.ReportType, &rep.Title, &rep.FromMs, &rep.ToMs, &rep.GeneratedAt, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &rep.Data)
		out = append(out, rep)
	}
	return out, rows.Err()
}
