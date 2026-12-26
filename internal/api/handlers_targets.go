package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"homenet-monitor/internal/bootstrap"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
)

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.st.ListTargets(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	groupFilter := strings.TrimSpace(r.URL.Query().Get("group"))
	typeFilter := strings.TrimSpace(r.URL.Query().Get("probe_type"))
	enabledFilter := strings.TrimSpace(r.URL.Query().Get("enabled"))

	latestLive := s.engine.GetLatestStatuses()
	latestICMP, _ := s.st.LatestICMPByTarget(r.Context())
	latestTCP, _ := s.st.LatestTCPByTarget(r.Context())
	latestDNS, _ := s.st.LatestDNSByTarget(r.Context())
	latestHTTP, _ := s.st.LatestHTTPByTarget(r.Context())

	filtered := make([]model.Target, 0, len(targets))
	for _, t := range targets {
		if groupFilter != "" && t.GroupName != groupFilter {
			continue
		}
		if typeFilter != "" && t.ProbeType != typeFilter {
			continue
		}
		if enabledFilter == "true" && !t.Enabled {
			continue
		}
		if enabledFilter == "false" && t.Enabled {
			continue
		}
		if ls, ok := latestLive[t.ID]; ok {
			cp := ls
			t.LatestStatus = &cp
		} else {
			t.LatestStatus = buildLatestFromDB(t, latestICMP, latestTCP, latestDNS, latestHTTP)
		}
		filtered = append(filtered, t)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"targets": filtered,
		"groups":  model.TargetGroups,
	})
}

func buildLatestFromDB(
	t model.Target,
	icmpMap map[int64]model.ICMPMetric,
	tcpMap map[int64]model.TCPMetric,
	dnsMap map[int64]model.DNSMetric,
	httpMap map[int64]model.HTTPMetric,
) *model.TargetLatestStatus {
	switch t.ProbeType {
	case "icmp":
		if m, ok := icmpMap[t.ID]; ok {
			loss := m.LossRate
			label := "healthy"
			if m.Received == 0 {
				label = "down"
			} else if m.LossRate >= t.LossWarnPct {
				label = "degraded"
			}
			lat := m.MedianRTT
			if lat == nil {
				lat = m.AvgRTT
			}
			return &model.TargetLatestStatus{
				TS: m.TS, Healthy: label == "healthy", StatusLabel: label,
				LatencyMs: lat, LossRate: &loss, JitterMs: m.Jitter,
				ResolvedIP: m.ResolvedIP, IPVersion: m.IPVersion, ErrorMsg: m.ErrorMsg,
			}
		}
	case "tcp":
		if m, ok := tcpMap[t.ID]; ok {
			label := "healthy"
			loss := 0.0
			if !m.Success {
				label = "down"
				loss = 100.0
			}
			return &model.TargetLatestStatus{
				TS: m.TS, Healthy: m.Success, StatusLabel: label,
				LatencyMs: m.ConnectMs, LossRate: &loss, ResolvedIP: m.ResolvedIP, IPVersion: m.IPVersion, ErrorMsg: m.ErrorMsg,
			}
		}
	case "dns":
		if m, ok := dnsMap[t.ID]; ok {
			label := "healthy"
			loss := 0.0
			if !m.Success {
				label = "down"
				loss = 100.0
			}
			return &model.TargetLatestStatus{
				TS: m.TS, Healthy: m.Success, StatusLabel: label,
				LatencyMs: m.LatencyMs, LossRate: &loss, RCode: m.RCode, ErrorMsg: m.ErrorMsg,
			}
		}
	case "http":
		if m, ok := httpMap[t.ID]; ok {
			label := "healthy"
			loss := 0.0
			if !m.Success {
				label = "down"
				loss = 100.0
			}
			tot := m.TotalMs
			return &model.TargetLatestStatus{
				TS: m.TS, Healthy: m.Success, StatusLabel: label,
				LatencyMs: &tot, LossRate: &loss, ResolvedIP: m.ResolvedIP, StatusCode: m.StatusCode, ErrorMsg: m.ErrorMsg,
			}
		}
	}
	return &model.TargetLatestStatus{StatusLabel: "pending"}
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var t model.Target
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&t); err != nil {
		writeErr(w, http.StatusBadRequest, "请求 JSON 格式错误")
		return
	}
	if err := probe.NormalizeAndValidateTarget(&t); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.st.CreateTarget(r.Context(), &t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.sched.Reload(r.Context())
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleUpdateTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的目标 ID")
		return
	}
	existing, err := s.st.GetTarget(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if existing == nil {
		writeErr(w, http.StatusNotFound, "探测目标不存在")
		return
	}
	var t model.Target
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&t); err != nil {
		writeErr(w, http.StatusBadRequest, "请求 JSON 格式错误")
		return
	}
	t.ID = id
	if err := probe.NormalizeAndValidateTarget(&t); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.st.UpdateTarget(r.Context(), &t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.sched.Reload(r.Context())
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的目标 ID")
		return
	}
	if err := s.st.DeleteTarget(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.sched.Reload(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func (s *Server) handleToggleTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的目标 ID")
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求体")
		return
	}
	if err := s.st.SetTargetEnabled(r.Context(), id, body.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.sched.Reload(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": body.Enabled})
}

func (s *Server) handleTestTarget(w http.ResponseWriter, r *http.Request) {
	var t model.Target
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&t); err != nil {
		writeErr(w, http.StatusBadRequest, "请求 JSON 格式错误")
		return
	}
	if t.ID > 0 && t.Address == "" {
		existing, err := s.st.GetTarget(r.Context(), t.ID)
		if err != nil || existing == nil {
			writeErr(w, http.StatusNotFound, "目标不存在")
			return
		}
		t = *existing
	} else {
		if t.Name == "" {
			t.Name = "即时测试"
		}
		if err := probe.NormalizeAndValidateTarget(&t); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	switch t.ProbeType {
	case "icmp":
		if t.PacketCount > 3 {
			t.PacketCount = 3
		}
		res := probe.RunICMP(ctx, t)
		writeJSON(w, http.StatusOK, map[string]any{"probe_type": "icmp", "result": res, "reachable": res.Received > 0})
	case "tcp":
		res := probe.RunTCP(ctx, t)
		writeJSON(w, http.StatusOK, map[string]any{"probe_type": "tcp", "result": res, "reachable": res.Success})
	case "dns":
		res := probe.RunDNS(ctx, t, nil)
		writeJSON(w, http.StatusOK, map[string]any{"probe_type": "dns", "result": res, "reachable": res.Success})
	case "http":
		res := probe.RunHTTP(ctx, t)
		writeJSON(w, http.StatusOK, map[string]any{"probe_type": "http", "result": res, "reachable": res.Success})
	default:
		writeErr(w, http.StatusBadRequest, "不支持的探测类型")
	}
}

func (s *Server) handleGetTemplates(w http.ResponseWriter, r *http.Request) {
	gw, iface := bootstrap.DetectDefaultGateway()
	writeJSON(w, http.StatusOK, map[string]any{
		"detected_gateway":   gw,
		"detected_interface": iface,
		"groups":             model.TargetGroups,
		"templates":          bootstrap.DefaultTemplates(),
	})
}

func (s *Server) handleApplyTemplates(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Templates []model.Target `json:"templates"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体格式错误")
		return
	}
	if len(body.Templates) == 0 {
		body.Templates = bootstrap.DefaultTemplates()
	}

	existing, _ := s.st.ListTargets(r.Context())
	seen := make(map[string]bool, len(existing))
	for _, e := range existing {
		seen[fmt.Sprintf("%s|%s|%d|%s|%s", e.ProbeType, e.Address, e.Port, e.DNSProtocol, e.DNSQueryDomain)] = true
	}

	created := 0
	skipped := 0
	for i := range body.Templates {
		t := body.Templates[i]
		if err := probe.NormalizeAndValidateTarget(&t); err != nil {
			skipped++
			continue
		}
		key := fmt.Sprintf("%s|%s|%d|%s|%s", t.ProbeType, t.Address, t.Port, t.DNSProtocol, t.DNSQueryDomain)
		if seen[key] {
			skipped++
			continue
		}
		if err := s.st.CreateTarget(r.Context(), &t); err == nil {
			seen[key] = true
			created++
		}
	}
	_ = s.sched.Reload(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"created": created, "skipped": skipped})
}

func (s *Server) handleVerifyReachability(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Targets []model.Target `json:"targets"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求体")
		return
	}
	if len(body.Targets) == 0 {
		body.Targets = bootstrap.DefaultTemplates()
	}
	if len(body.Targets) > 30 {
		body.Targets = body.Targets[:30]
	}

	type checkResult struct {
		Name       string   `json:"name"`
		Address    string   `json:"address"`
		ProbeType  string   `json:"probe_type"`
		Reachable  bool     `json:"reachable"`
		LatencyMs  *float64 `json:"latency_ms,omitempty"`
		ResolvedIP string   `json:"resolved_ip,omitempty"`
		ErrorMsg   string   `json:"error_msg,omitempty"`
	}

	results := make([]checkResult, len(body.Targets))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	for i, tgt := range body.Targets {
		wg.Add(1)
		go func(idx int, t model.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := checkResult{Name: t.Name, Address: t.Address, ProbeType: t.ProbeType}
			if err := probe.NormalizeAndValidateTarget(&t); err != nil {
				res.ErrorMsg = err.Error()
				results[idx] = res
				return
			}
			switch t.ProbeType {
			case "icmp":
				t.PacketCount = 2
				t.TimeoutMs = min(t.TimeoutMs, 2000)
				m := probe.RunICMP(ctx, t)
				res.Reachable = m.Received > 0
				res.LatencyMs = m.AvgRTT
				res.ResolvedIP = m.ResolvedIP
				res.ErrorMsg = m.ErrorMsg
			case "tcp":
				t.TimeoutMs = min(t.TimeoutMs, 3000)
				m := probe.RunTCP(ctx, t)
				res.Reachable = m.Success
				res.LatencyMs = m.ConnectMs
				res.ResolvedIP = m.ResolvedIP
				res.ErrorMsg = m.ErrorMsg
			case "dns":
				t.TimeoutMs = min(t.TimeoutMs, 3000)
				m := probe.RunDNS(ctx, t, nil)
				res.Reachable = m.Success
				res.LatencyMs = m.LatencyMs
				res.ErrorMsg = m.ErrorMsg
			case "http":
				t.TimeoutMs = min(t.TimeoutMs, 5000)
				m := probe.RunHTTP(ctx, t)
				res.Reachable = m.Success
				tot := m.TotalMs
				if m.Success {
					res.LatencyMs = &tot
				}
				res.ResolvedIP = m.ResolvedIP
				res.ErrorMsg = m.ErrorMsg
			}
			results[idx] = res
		}(i, tgt)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (s *Server) handleExportTargetsCSV(w http.ResponseWriter, r *http.Request) {
	targets, err := s.st.ListTargets(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="homenet-targets.csv"`)
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM for Excel Chinese compatibility
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"name", "group_name", "probe_type", "address", "port", "ip_version",
		"interval_sec", "timeout_ms", "packet_count", "packet_interval_ms",
		"dns_protocol", "dns_query_domain", "dns_record_type",
		"http_method", "http_expected_status", "loss_warn_pct", "latency_warn_ms",
		"tags", "is_core", "enabled", "description",
	})
	for _, t := range targets {
		_ = cw.Write([]string{
			safeCSVCell(t.Name), safeCSVCell(t.GroupName), t.ProbeType, safeCSVCell(t.Address), strconv.Itoa(t.Port), t.IPVersion,
			strconv.Itoa(t.IntervalSec), strconv.Itoa(t.TimeoutMs), strconv.Itoa(t.PacketCount), strconv.Itoa(t.PacketIntervalMs),
			t.DNSProtocol, safeCSVCell(t.DNSQueryDomain), t.DNSRecordType,
			t.HTTPMethod, strconv.Itoa(t.HTTPExpectedStatus), fmt.Sprintf("%.2f", t.LossWarnPct), fmt.Sprintf("%.2f", t.LatencyWarnMs),
			safeCSVCell(strings.Join(t.Tags, ";")), strconv.FormatBool(t.IsCore), strconv.FormatBool(t.Enabled), safeCSVCell(t.Description),
		})
	}
	cw.Flush()
}

func (s *Server) handleImportTargetsCSV(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取 CSV 内容失败")
		return
	}
	content := strings.TrimPrefix(string(raw), "\uFEFF")
	cr := csv.NewReader(strings.NewReader(content))
	records, err := cr.ReadAll()
	if err != nil || len(records) < 2 {
		writeErr(w, http.StatusBadRequest, "CSV 格式不正确或无数据行")
		return
	}
	if len(records)-1 > 200 {
		writeErr(w, http.StatusBadRequest, "单次 CSV 批量导入最多支持 200 条目标")
		return
	}

	headerIdx := make(map[string]int)
	for i, h := range records[0] {
		headerIdx[strings.TrimSpace(strings.ToLower(h))] = i
	}
	get := func(row []string, key string) string {
		if idx, ok := headerIdx[key]; ok && idx < len(row) {
			return strings.TrimSpace(row[idx])
		}
		return ""
	}

	imported := 0
	var errs []string
	for rowNum, row := range records[1:] {
		t := model.Target{
			Name:               get(row, "name"),
			GroupName:          get(row, "group_name"),
			ProbeType:          get(row, "probe_type"),
			Address:            get(row, "address"),
			Port:               atoi(get(row, "port")),
			IPVersion:          get(row, "ip_version"),
			IntervalSec:        atoi(get(row, "interval_sec")),
			TimeoutMs:          atoi(get(row, "timeout_ms")),
			PacketCount:        atoi(get(row, "packet_count")),
			PacketIntervalMs:   atoi(get(row, "packet_interval_ms")),
			DNSProtocol:        get(row, "dns_protocol"),
			DNSQueryDomain:     get(row, "dns_query_domain"),
			DNSRecordType:      get(row, "dns_record_type"),
			HTTPMethod:         get(row, "http_method"),
			HTTPExpectedStatus: atoi(get(row, "http_expected_status")),
			LossWarnPct:        atof(get(row, "loss_warn_pct")),
			LatencyWarnMs:      atof(get(row, "latency_warn_ms")),
			IsCore:             strings.EqualFold(get(row, "is_core"), "true") || get(row, "is_core") == "1",
			Enabled:            !strings.EqualFold(get(row, "enabled"), "false") && get(row, "enabled") != "0",
			Description:        get(row, "description"),
		}
		if tags := get(row, "tags"); tags != "" {
			for _, tg := range strings.Split(tags, ";") {
				if tg = strings.TrimSpace(tg); tg != "" {
					t.Tags = append(t.Tags, tg)
				}
			}
		}
		if err := probe.NormalizeAndValidateTarget(&t); err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 行: %v", rowNum+2, err))
			continue
		}
		if err := s.st.CreateTarget(r.Context(), &t); err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 行写入失败: %v", rowNum+2, err))
			continue
		}
		imported++
	}
	_ = s.sched.Reload(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"imported": imported, "errors": errs})
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func atof(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}
