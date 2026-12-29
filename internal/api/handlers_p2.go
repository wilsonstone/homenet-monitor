package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"homenet-monitor/internal/forensics"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
)

// --- Phase 2: Calendar Network Quality Heatmap (Date x Hour) ---

func (s *Server) handleHeatmap(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 {
		days = 14
	}
	if days > 60 {
		days = 60
	}
	targetID, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)

	now := time.Now().In(time.Local)
	startDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local).AddDate(0, 0, -(days - 1))
	fromMs := startDay.UnixMilli()
	toMs := now.UnixMilli()

	// Combine 1h rollups (for historical days) with raw ICMP metrics (for current/recent hours)
	type hourAgg struct {
		cycles    int
		succ      int
		lossSum   float64
		rttSum    float64
		rttCnt    int
		p95Max    float64
		hasP95    bool
		jitterSum float64
		jitterCnt int
		incidents int
	}
	byHour := map[int64]*hourAgg{}
	getBucket := func(tsMs int64) *hourAgg {
		t := time.UnixMilli(tsMs).In(time.Local)
		b := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.Local).UnixMilli()
		a, ok := byHour[b]
		if !ok {
			a = &hourAgg{}
			byHour[b] = a
		}
		return a
	}

	rollups, _ := s.st.QueryRollups(ctx, "1h", targetID, fromMs, toMs)
	rollupHours := map[int64]bool{}
	for _, ru := range rollups {
		if ru.ProbeType != "icmp" {
			continue
		}
		a := getBucket(ru.BucketTS)
		a.cycles += ru.SampleCount
		a.succ += ru.SuccessCount
		a.lossSum += ru.AvgLoss * float64(max(ru.SampleCount, 1))
		if ru.AvgRTT != nil {
			a.rttSum += *ru.AvgRTT * float64(max(ru.SampleCount, 1))
			a.rttCnt += max(ru.SampleCount, 1)
		}
		if ru.P95RTT != nil && (!a.hasP95 || *ru.P95RTT > a.p95Max) {
			a.p95Max = *ru.P95RTT
			a.hasP95 = true
		}
		if ru.AvgJitter != nil {
			a.jitterSum += *ru.AvgJitter
			a.jitterCnt++
		}
		t := time.UnixMilli(ru.BucketTS).In(time.Local)
		b := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.Local).UnixMilli()
		rollupHours[b] = true
	}

	// Overlay raw ICMP rows for the last 48h where rollups may not have closed the current hour yet
	rawFrom := max(fromMs, now.Add(-48*time.Hour).UnixMilli())
	rawRows, _ := s.st.QueryICMPMetrics(ctx, targetID, rawFrom, toMs, 50000)
	rawByHour := map[int64][]model.ICMPMetric{}
	for _, m := range rawRows {
		t := time.UnixMilli(m.TS).In(time.Local)
		b := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.Local).UnixMilli()
		if rollupHours[b] && now.UnixMilli()-b > 2*3600_000 {
			continue
		}
		rawByHour[b] = append(rawByHour[b], m)
	}
	for b, list := range rawByHour {
		sum := probe.ComputeICMPWindowSummary(list)
		a := &hourAgg{
			cycles: sum.SampleCycles,
			succ:   sum.SuccessCycles,
		}
		if sum.LossRate != nil {
			a.lossSum = *sum.LossRate * float64(max(sum.SampleCycles, 1))
		}
		if sum.AvgRTT != nil {
			a.rttSum = *sum.AvgRTT * float64(max(sum.SampleCycles, 1))
			a.rttCnt = max(sum.SampleCycles, 1)
		}
		if sum.P95RTT != nil {
			a.p95Max = *sum.P95RTT
			a.hasP95 = true
		}
		if sum.AvgJitter != nil {
			a.jitterSum = *sum.AvgJitter
			a.jitterCnt = 1
		}
		byHour[b] = a
	}

	// Count network incidents per hour (exclude L1 probe_self anomalies)
	incidents, _ := s.st.ListIncidents(ctx, "all", fromMs, toMs, 500)
	for _, inc := range incidents {
		if inc.FaultType == "probe_self" {
			continue
		}
		getBucket(inc.StartedAt).incidents++
	}

	// Compute dynamic daytime baseline RTT (09:00-17:00) for peak degradation comparison
	var dayRTTSum float64
	var dayRTTCnt int
	for b, a := range byHour {
		if a.rttCnt == 0 {
			continue
		}
		hr := time.UnixMilli(b).In(time.Local).Hour()
		if hr >= 9 && hr <= 16 {
			dayRTTSum += a.rttSum / float64(a.rttCnt)
			dayRTTCnt++
		}
	}
	dayBaseline := 35.0
	if dayRTTCnt > 0 {
		dayBaseline = math.Max(10.0, dayRTTSum/float64(dayRTTCnt))
	}

	dates := make([]string, 0, days)
	cells := make([]model.HeatmapCell, 0, days*24)
	var peakRTTSum, peakLossSum float64
	var peakHours int

	for d := 0; d < days; d++ {
		dayTime := startDay.AddDate(0, 0, d)
		dateStr := dayTime.Format("2006-01-02")
		dates = append(dates, dateStr)

		for hr := 0; hr < 24; hr++ {
			bTime := time.Date(dayTime.Year(), dayTime.Month(), dayTime.Day(), hr, 0, 0, 0, time.Local)
			bts := bTime.UnixMilli()
			cell := model.HeatmapCell{
				Date:     dateStr,
				Hour:     hr,
				BucketTS: bts,
				Level:    "no_data",
			}
			if a, ok := byHour[bts]; ok && a.cycles > 0 {
				cell.SampleCycles = a.cycles
				cell.Incidents = a.incidents
				avail := math.Round(float64(a.succ)/float64(a.cycles)*10000) / 100
				loss := math.Round((a.lossSum/float64(a.cycles))*100) / 100
				cell.Availability = &avail
				cell.LossRate = &loss
				if a.rttCnt > 0 {
					avg := math.Round((a.rttSum/float64(a.rttCnt))*100) / 100
					cell.AvgRTT = &avg
					if hr >= 19 && hr <= 22 {
						peakRTTSum += avg
						peakLossSum += loss
						peakHours++
					}
				}
				if a.hasP95 {
					p95 := math.Round(a.p95Max*100) / 100
					cell.P95RTT = &p95
				}
				if a.jitterCnt > 0 {
					j := math.Round((a.jitterSum/float64(a.jitterCnt))*100) / 100
					cell.AvgJitter = &j
				}
				cell.Level = classifyHeatmapLevel(avail, loss, cell.AvgRTT, dayBaseline)
			}
			cells = append(cells, cell)
		}
	}

	var peakAvgRTT, peakAvgLoss *float64
	if peakHours > 0 {
		r := math.Round(peakRTTSum/float64(peakHours)*100) / 100
		l := math.Round(peakLossSum/float64(peakHours)*100) / 100
		peakAvgRTT = &r
		peakAvgLoss = &l
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"days":            days,
		"dates":           dates,
		"cells":           cells,
		"day_baseline_ms": math.Round(dayBaseline*10) / 10,
		"evening_peak": map[string]any{
			"hours_sampled": peakHours,
			"avg_rtt_ms":    peakAvgRTT,
			"avg_loss_pct":  peakAvgLoss,
		},
	})
}

func classifyHeatmapLevel(avail, loss float64, avgRTT *float64, baseline float64) string {
	if avail < 95.0 || loss >= 5.0 {
		return "severe"
	}
	rttElevated := avgRTT != nil && *avgRTT > baseline*1.8 && (*avgRTT-baseline) >= 25
	rttMinor := avgRTT != nil && *avgRTT > baseline*1.35 && (*avgRTT-baseline) >= 12
	if avail < 99.0 || loss >= 2.0 || rttElevated {
		return "degraded"
	}
	if loss >= 0.5 || rttMinor {
		return "minor"
	}
	return "normal"
}

// --- Phase 2: MTR / Traceroute & Path Diff ---

func (s *Server) handleRunTrace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetID  int64  `json:"target_id"`
		Address   string `json:"address"`
		IPVersion string `json:"ip_version"`
		Protocol  string `json:"protocol"`
		Port      int    `json:"port"`
		MaxHops   int    `json:"max_hops"`
		Rounds    int    `json:"rounds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	cfg := probe.MTRConfig{
		TargetID:    body.TargetID,
		Address:     strings.TrimSpace(body.Address),
		IPVersion:   strings.ToLower(strings.TrimSpace(body.IPVersion)),
		Protocol:    strings.ToLower(strings.TrimSpace(body.Protocol)),
		Port:        body.Port,
		MaxHops:     body.MaxHops,
		Rounds:      body.Rounds,
		TriggerType: "manual",
	}
	if cfg.TargetID > 0 {
		tgt, err := s.st.GetTarget(r.Context(), cfg.TargetID)
		if err != nil || tgt == nil {
			writeErr(w, http.StatusNotFound, "目标不存在")
			return
		}
		cfg.TargetName = tgt.Name
		if cfg.Address == "" {
			cfg.Address = tgt.Address
		}
		if cfg.IPVersion == "" {
			cfg.IPVersion = tgt.IPVersion
		}
	}
	if cfg.Address == "" {
		writeErr(w, http.StatusBadRequest, "请提供目标 ID 或有效的 IP/域名")
		return
	}
	if strings.ContainsAny(cfg.Address, " \t\r\n;|&$`<>\\") {
		writeErr(w, http.StatusBadRequest, "目标地址包含非法字符")
		return
	}
	if cfg.Protocol == "" {
		cfg.Protocol = "icmp"
	}
	if cfg.IPVersion == "" {
		cfg.IPVersion = "auto"
	}

	select {
	case s.mtrSem <- struct{}{}:
		defer func() { <-s.mtrSem }()
	default:
		writeErr(w, http.StatusTooManyRequests, "当前已有 3 个 MTR 追踪任务在运行，请稍后再试")
		return
	}

	prev, _ := s.st.LatestRouteTraceFor(r.Context(), cfg.TargetID, cfg.Address, cfg.IPVersion, cfg.Protocol)
	traceCtx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	tr := probe.RunMTR(traceCtx, cfg, prev)
	if err := s.st.InsertRouteTrace(r.Context(), &tr); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Feed into Rule 11 (route change latency degradation) & Alerts
	s.engine.ObserveRouteTrace(r.Context(), tr, prev)
	if tr.PathChanged && s.notifier != nil {
		s.notifier.Dispatch(r.Context(), fmt.Sprintf("MTR-%d", tr.ID), "route_changed", "info",
			fmt.Sprintf("检测到路由路径变化：%s", tr.Address),
			strings.Join(tr.Analysis.Reasons, "\n"), false)
	}
	s.sse.Broadcast("route_trace", tr)
	writeJSON(w, http.StatusOK, tr)
}

func (s *Server) handleListTraces(w http.ResponseWriter, r *http.Request) {
	tid, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)
	addr := strings.TrimSpace(r.URL.Query().Get("address"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.st.ListRouteTraces(r.Context(), tid, addr, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"traces": list})
}

func (s *Server) handleGetTrace(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的路由追踪 ID")
		return
	}
	tr, err := s.st.GetRouteTrace(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tr == nil {
		writeErr(w, http.StatusNotFound, "追踪记录不存在")
		return
	}
	writeJSON(w, http.StatusOK, tr)
}

func (s *Server) handleDiffTraces(w http.ResponseWriter, r *http.Request) {
	fromID, _ := strconv.ParseInt(r.URL.Query().Get("from_id"), 10, 64)
	toID, _ := strconv.ParseInt(r.URL.Query().Get("to_id"), 10, 64)
	if fromID <= 0 || toID <= 0 {
		writeErr(w, http.StatusBadRequest, "请提供有效的 from_id 和 to_id")
		return
	}
	a, err := s.st.GetRouteTrace(r.Context(), fromID)
	b, err2 := s.st.GetRouteTrace(r.Context(), toID)
	if err != nil || err2 != nil || a == nil || b == nil {
		writeErr(w, http.StatusNotFound, "指定的历史追踪记录不存在")
		return
	}

	maxH := max(len(a.Hops), len(b.Hops))
	type hopDiff struct {
		Hop       int      `json:"hop"`
		FromIP    string   `json:"from_ip"`
		ToIP      string   `json:"to_ip"`
		FromASN   string   `json:"from_asn"`
		ToASN     string   `json:"to_asn"`
		FromAvgMs *float64 `json:"from_avg_ms"`
		ToAvgMs   *float64 `json:"to_avg_ms"`
		Changed   bool     `json:"changed"`
	}
	diffs := make([]hopDiff, 0, maxH)
	for i := 0; i < maxH; i++ {
		hd := hopDiff{Hop: i + 1}
		if i < len(a.Hops) {
			hd.FromIP = a.Hops[i].IP
			hd.FromASN = a.Hops[i].ASN
			hd.FromAvgMs = a.Hops[i].AvgMs
		}
		if i < len(b.Hops) {
			hd.ToIP = b.Hops[i].IP
			hd.ToASN = b.Hops[i].ASN
			hd.ToAvgMs = b.Hops[i].AvgMs
		}
		hd.Changed = hd.FromIP != hd.ToIP
		diffs = append(diffs, hd)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from":     a,
		"to":       b,
		"diffs":    diffs,
		"analysis": probe.AnalyzeTrace(b, a),
	})
}

// --- Phase 2: Incident Forensics & Export (HTML / PDF / CSV) ---

func (s *Server) handleGetForensics(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效事件 ID")
		return
	}
	inc, err := s.st.GetIncident(r.Context(), id)
	if err != nil || inc == nil {
		writeErr(w, http.StatusNotFound, "事件不存在")
		return
	}
	if inc.ResolvedAt != nil && s.forensicsCol != nil {
		s.forensicsCol.RefreshPostRecovery(r.Context(), *inc)
	}
	f, err := s.st.GetIncidentForensics(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"incident":  inc,
		"forensics": f,
	})
}

func (s *Server) handleCaptureForensics(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效事件 ID")
		return
	}
	inc, err := s.st.GetIncident(r.Context(), id)
	if err != nil || inc == nil {
		writeErr(w, http.StatusNotFound, "事件不存在")
		return
	}
	if s.forensicsCol == nil {
		writeErr(w, http.StatusServiceUnavailable, "取证采集器未初始化")
		return
	}
	capCtx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	f, err := s.forensicsCol.CaptureNow(capCtx, *inc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleExportForensics(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效事件 ID")
		return
	}
	inc, err := s.st.GetIncident(r.Context(), id)
	if err != nil || inc == nil {
		writeErr(w, http.StatusNotFound, "事件不存在")
		return
	}
	if inc.ResolvedAt != nil && s.forensicsCol != nil {
		s.forensicsCol.RefreshPostRecovery(r.Context(), *inc)
	}
	f, _ := s.st.GetIncidentForensics(r.Context(), id)
	mask := r.URL.Query().Get("mask") != "false" // default true (privacy masking ON)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "html"
	}

	switch format {
	case "pdf":
		data := forensics.RenderPDF(*inc, f, mask)
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-forensics.pdf"`, inc.EventCode))
		_, _ = w.Write(data)
	case "csv":
		data := forensics.RenderCSV(*inc, f, mask)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-forensics.csv"`, inc.EventCode))
		_, _ = w.Write(data)
	default:
		htmlDoc := forensics.RenderHTML(*inc, f, mask)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-forensics.html"`, inc.EventCode))
		_, _ = w.Write([]byte(htmlDoc))
	}
}

// --- Phase 2: Alert Channels, Rules, Deliveries & External Heartbeat ---

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeJSON(w, http.StatusOK, map[string]any{"channels": []any{}})
		return
	}
	list, err := s.notifier.ListChannelsMasked(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": list})
}

func (s *Server) handleSaveAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeErr(w, http.StatusServiceUnavailable, "告警服务未初始化")
		return
	}
	var ch model.AlertChannel
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&ch); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if idStr := chi.URLParam(r, "id"); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "无效通道 ID")
			return
		}
		ch.ID = id
	}
	if err := s.notifier.SaveChannel(r.Context(), &ch); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": ch.ID, "saved": true})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效通道 ID")
		return
	}
	if err := s.st.DeleteAlertChannel(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效通道 ID")
		return
	}
	if s.notifier == nil {
		writeErr(w, http.StatusServiceUnavailable, "告警服务未初始化")
		return
	}
	if err := s.notifier.TestChannel(r.Context(), id); err != nil {
		writeErr(w, http.StatusBadGateway, "测试发送失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.ListAlertRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": list})
}

func (s *Server) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(chi.URLParam(r, "key"))
	if key == "" {
		writeErr(w, http.StatusBadRequest, "规则标识不能为空")
		return
	}
	var rule model.AlertRule
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	rule.RuleKey = key
	if rule.CooldownSec < 0 {
		rule.CooldownSec = 0
	}
	if err := s.st.UpsertAlertRule(r.Context(), &rule); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleListAlertDeliveries(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.st.ListAlertDeliveries(r.Context(), status, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": list})
}

func (s *Server) handleReplayAlerts(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeJSON(w, http.StatusOK, map[string]any{"replayed": 0})
		return
	}
	n := s.notifier.ReplayPending(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"replayed": n})
}

func (s *Server) handleGetHeartbeat(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeJSON(w, http.StatusOK, model.HeartbeatConfig{})
		return
	}
	writeJSON(w, http.StatusOK, s.notifier.GetHeartbeatMasked())
}

func (s *Server) handleSaveHeartbeat(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeErr(w, http.StatusServiceUnavailable, "告警服务未初始化")
		return
	}
	var cfg model.HeartbeatConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := s.notifier.SaveHeartbeat(r.Context(), cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.notifier.GetHeartbeatMasked())
}
