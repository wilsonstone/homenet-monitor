package api

import (
	"encoding/csv"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"homenet-monitor/internal/health"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
)

func parseTimeRange(r *http.Request) (fromMs int64, toMs int64, label string) {
	now := time.Now()
	toMs = now.UnixMilli()
	if fStr := r.URL.Query().Get("from"); fStr != "" {
		if f, err := strconv.ParseInt(fStr, 10, 64); err == nil && f > 0 {
			fromMs = f
			if tStr := r.URL.Query().Get("to"); tStr != "" {
				if t, err := strconv.ParseInt(tStr, 10, 64); err == nil && t > f {
					toMs = t
				}
			}
			return fromMs, toMs, "custom"
		}
	}

	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	if rng == "" {
		rng = "1h"
	}
	var dur time.Duration
	switch rng {
	case "15m":
		dur = 15 * time.Minute
	case "1h":
		dur = 1 * time.Hour
	case "6h":
		dur = 6 * time.Hour
	case "24h":
		dur = 24 * time.Hour
	case "7d":
		dur = 7 * 24 * time.Hour
	case "30d":
		dur = 30 * 24 * time.Hour
	default:
		rng = "1h"
		dur = 1 * time.Hour
	}
	return now.Add(-dur).UnixMilli(), toMs, rng
}

type overviewCore struct {
	rangeLabel      string
	fromMs          int64
	toMs            int64
	targetMap       map[int64]model.Target
	icmpRows        []model.ICMPMetric
	dnsRows         []model.DNSMetric
	recentIncidents []model.Incident
	scoreReport     health.ScoreReport
	kpis            map[string]any
}

func (s *Server) computeOverviewCore(r *http.Request, includeDetails bool) (*overviewCore, error) {
	ctx := r.Context()
	fromMs, toMs, rangeLabel := parseTimeRange(r)

	targets, err := s.st.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	targetMap := make(map[int64]model.Target, len(targets))
	for _, t := range targets {
		targetMap[t.ID] = t
	}

	spanMs := toMs - fromMs
	var icmpRows []model.ICMPMetric
	usedRollup := false
	// For long multi-day ranges (>24h), prefer pre-aggregated rollups so 7d/30d queries stay fast and survive raw data pruning.
	if spanMs > 24*3600_000 {
		gran := "5m"
		if spanMs > 7*24*3600_000 {
			gran = "1h"
		}
		if rollups, err := s.st.QueryRollups(ctx, gran, 0, fromMs, toMs); err == nil && len(rollups) > 0 {
			for _, ru := range rollups {
				if ru.ProbeType != "icmp" {
					continue
				}
				t := targetMap[ru.TargetID]
				ipVer := t.IPVersion
				if ipVer == "" || ipVer == "auto" {
					ipVer = "ipv4"
				}
				// Preserve exact weighted packet loss across rollup buckets
				wSent := max(ru.SampleCount, 1) * 100
				wRecv := int(math.Round((100.0 - ru.AvgLoss) * float64(max(ru.SampleCount, 1))))
				if wRecv < 0 {
					wRecv = 0
				}
				icmpRows = append(icmpRows, model.ICMPMetric{
					TargetID:  ru.TargetID,
					TS:        ru.BucketTS,
					IPVersion: ipVer,
					Sent:      wSent,
					Received:  wRecv,
					LossRate:  ru.AvgLoss,
					MinRTT:    ru.MinRTT,
					MaxRTT:    ru.MaxRTT,
					AvgRTT:    ru.AvgRTT,
					MedianRTT: ru.MedianRTT,
					Jitter:    ru.AvgJitter,
				})
			}
			usedRollup = len(icmpRows) > 0
		}
	}
	if !usedRollup {
		icmpRows, _ = s.st.QueryICMPMetrics(ctx, 0, fromMs, toMs, 50000)
	}
	tcpRows, _ := s.st.QueryTCPMetrics(ctx, 0, fromMs, toMs, 10000)
	dnsRows, _ := s.st.QueryDNSMetrics(ctx, 0, fromMs, toMs, 10000)
	httpRows, _ := s.st.QueryHTTPMetrics(ctx, 0, fromMs, toMs, 10000)

	// Today's incidents (exclude L1 probe_self anomalies from network fault stats & outage totals)
	now := time.Now()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).UnixMilli()
	todayIncidents, _ := s.st.ListIncidents(ctx, "all", todayStart, toMs, 500)
	var recentIncidents []model.Incident
	if includeDetails {
		rawRecent, _ := s.st.ListIncidents(ctx, "all", 0, 0, 60)
		recentIncidents = make([]model.Incident, 0, 15)
		for _, inc := range rawRecent {
			if inc.FaultType == "probe_self" {
				continue
			}
			recentIncidents = append(recentIncidents, inc)
			if len(recentIncidents) >= 15 {
				break
			}
		}
	}

	var todayOutageSec int64
	todayFaultCount := 0
	openCritical := 0
	openWarning := 0
	for _, inc := range todayIncidents {
		if inc.FaultType == "probe_self" {
			continue
		}
		todayFaultCount++
		if inc.Status == "open" {
			todayOutageSec += max((toMs-inc.StartedAt)/1000, 1)
			if inc.Severity == "critical" {
				openCritical++
			} else {
				openWarning++
			}
		} else {
			todayOutageSec += inc.DurationSec
		}
	}

	scoreReport := health.Calculate(health.Input{
		Targets:     targetMap,
		ICMPMetrics: icmpRows,
		TCPMetrics:  tcpRows,
		DNSMetrics:  dnsRows,
		HTTPMetrics: httpRows,
	})

	icmpSum := probe.ComputeICMPWindowSummary(icmpRows)

	netStatus := "正常"
	netStatusCode := "healthy"
	if !scoreReport.DataSufficient {
		netStatus = "采集中"
		netStatusCode = "pending"
	} else if openCritical > 0 || (scoreReport.Score != nil && *scoreReport.Score < 60) {
		netStatus = "严重异常"
		netStatusCode = "critical"
	} else if openWarning > 0 || (scoreReport.Score != nil && *scoreReport.Score < 85) {
		netStatus = "波动/降级"
		netStatusCode = "degraded"
	}

	enabledCount := 0
	for _, t := range targets {
		if t.Enabled {
			enabledCount++
		}
	}

	var wanDown, wanUp any
	if s.snmpCol != nil {
		if rx, tx, ok := s.snmpCol.CurrentWANMbps(); ok {
			wanDown = rx
			wanUp = tx
		}
	}
	if wanDown == nil {
		if latestWAN, err := s.st.LatestWANInterfaceSample(ctx); err == nil && latestWAN != nil && time.Now().UnixMilli()-latestWAN.TS <= 300_000 {
			wanDown = latestWAN.RxMbps
			wanUp = latestWAN.TxMbps
		}
	}

	return &overviewCore{
		rangeLabel:      rangeLabel,
		fromMs:          fromMs,
		toMs:            toMs,
		targetMap:       targetMap,
		icmpRows:        icmpRows,
		dnsRows:         dnsRows,
		recentIncidents: recentIncidents,
		scoreReport:     scoreReport,
		kpis: map[string]any{
			"status":            netStatus,
			"status_code":       netStatusCode,
			"availability":      icmpSum.Availability,
			"avg_rtt":           icmpSum.AvgRTT,
			"p95_rtt":           icmpSum.P95RTT,
			"loss_rate":         icmpSum.LossRate,
			"avg_jitter":        icmpSum.AvgJitter,
			"today_incidents":   todayFaultCount,
			"today_outage_sec":  todayOutageSec,
			"active_targets":    enabledCount,
			"total_targets":     len(targets),
			"sample_cycles":     icmpSum.SampleCycles,
			"wan_download_mbps": wanDown,
			"wan_upload_mbps":   wanUp,
		},
	}, nil
}

// handlePublicOverview returns read-only aggregate network status, KPI summary, and explainable health score
// without exposing internal IPs, gateway topology, target lists, incidents, or sensitive configuration.
func (s *Server) handlePublicOverview(w http.ResponseWriter, r *http.Request) {
	cnt, err := s.st.CountUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cnt == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"initialized": false,
		})
		return
	}
	core, err := s.computeOverviewCore(r, false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":  true,
		"public_mode":  true,
		"range":        core.rangeLabel,
		"from_ms":      core.fromMs,
		"to_ms":        core.toMs,
		"health_score": core.scoreReport,
		"kpis":         core.kpis,
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	core, err := s.computeOverviewCore(r, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Build time-bucketed overall trend
	trend := buildOverviewTrend(core.icmpRows, core.fromMs, core.toMs)

	// Domestic vs International & ISP comparison
	regionComp := buildGroupComparison(core.icmpRows, core.targetMap, func(g string) string {
		switch g {
		case "家庭局域网", "家庭路由器", "光猫":
			return "家庭内网"
		case "国际公共DNS", "国际互联网", "AI服务":
			return "国际互联网"
		default:
			return "国内互联网"
		}
	})
	ispComp := buildGroupComparison(core.icmpRows, core.targetMap, func(g string) string {
		switch g {
		case "国内电信", "国内移动", "国内联通", "运营商接入网", "运营商省网":
			return g
		default:
			return ""
		}
	})
	ipVerComp := buildIPVersionComparison(core.icmpRows)
	dnsRanking := buildDNSRanking(core.dnsRows, core.targetMap)
	wanSamples, _ := s.st.QuerySNMPInterfaceSamples(r.Context(), 0, "wan", core.fromMs, core.toMs, 600)

	writeJSON(w, http.StatusOK, map[string]any{
		"range":                 core.rangeLabel,
		"from_ms":               core.fromMs,
		"to_ms":                 core.toMs,
		"health_score":          core.scoreReport,
		"kpis":                  core.kpis,
		"trend":                 trend,
		"wan_traffic":           wanSamples,
		"region_comparison":     regionComp,
		"isp_comparison":        ispComp,
		"ip_version_comparison": ipVerComp,
		"dns_ranking":           dnsRanking,
		"recent_incidents":      core.recentIncidents,
	})
}

type trendPoint struct {
	TS       int64    `json:"ts"`
	AvgRTT   *float64 `json:"avg_rtt"`
	P95RTT   *float64 `json:"p95_rtt"`
	LossRate float64  `json:"loss_rate"`
	Samples  int      `json:"samples"`
}

func buildOverviewTrend(rows []model.ICMPMetric, fromMs, toMs int64) []trendPoint {
	if len(rows) == 0 {
		return []trendPoint{}
	}
	span := toMs - fromMs
	bucketMs := int64(30_000)
	switch {
	case span > 7*24*3600_000:
		bucketMs = 3600_000
	case span > 24*3600_000:
		bucketMs = 15 * 60_000
	case span > 6*3600_000:
		bucketMs = 5 * 60_000
	case span > 3600_000:
		bucketMs = 60_000
	}

	grouped := make(map[int64][]model.ICMPMetric)
	for _, r := range rows {
		b := (r.TS / bucketMs) * bucketMs
		grouped[b] = append(grouped[b], r)
	}
	keys := make([]int64, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	pts := make([]trendPoint, 0, len(keys))
	for _, b := range keys {
		sum := probe.ComputeICMPWindowSummary(grouped[b])
		var loss float64
		if sum.LossRate != nil {
			loss = *sum.LossRate
		}
		pts = append(pts, trendPoint{
			TS:       b,
			AvgRTT:   sum.AvgRTT,
			P95RTT:   sum.P95RTT,
			LossRate: loss,
			Samples:  sum.SampleCycles,
		})
	}
	return pts
}

type comparisonRow struct {
	Label        string   `json:"label"`
	SampleCycles int      `json:"sample_cycles"`
	AvgRTT       *float64 `json:"avg_rtt"`
	P95RTT       *float64 `json:"p95_rtt"`
	LossRate     *float64 `json:"loss_rate"`
	AvgJitter    *float64 `json:"avg_jitter"`
	Availability *float64 `json:"availability"`
}

func buildGroupComparison(rows []model.ICMPMetric, tmap map[int64]model.Target, classifier func(string) string) []comparisonRow {
	buckets := make(map[string][]model.ICMPMetric)
	for _, r := range rows {
		t, ok := tmap[r.TargetID]
		if !ok {
			continue
		}
		lbl := classifier(t.GroupName)
		if lbl == "" {
			continue
		}
		buckets[lbl] = append(buckets[lbl], r)
	}
	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]comparisonRow, 0, len(keys))
	for _, k := range keys {
		s := probe.ComputeICMPWindowSummary(buckets[k])
		out = append(out, comparisonRow{
			Label: k, SampleCycles: s.SampleCycles, AvgRTT: s.AvgRTT, P95RTT: s.P95RTT,
			LossRate: s.LossRate, AvgJitter: s.AvgJitter, Availability: s.Availability,
		})
	}
	return out
}

func buildIPVersionComparison(rows []model.ICMPMetric) []comparisonRow {
	buckets := map[string][]model.ICMPMetric{}
	for _, r := range rows {
		ver := strings.ToUpper(r.IPVersion)
		if ver == "" {
			ver = "IPV4"
		}
		buckets[ver] = append(buckets[ver], r)
	}
	out := make([]comparisonRow, 0, 2)
	for _, ver := range []string{"IPV4", "IPV6"} {
		list := buckets[ver]
		if len(list) == 0 {
			continue
		}
		s := probe.ComputeICMPWindowSummary(list)
		out = append(out, comparisonRow{
			Label: ver, SampleCycles: s.SampleCycles, AvgRTT: s.AvgRTT, P95RTT: s.P95RTT,
			LossRate: s.LossRate, AvgJitter: s.AvgJitter, Availability: s.Availability,
		})
	}
	return out
}

type dnsRankItem struct {
	TargetID    int64    `json:"target_id"`
	Name        string   `json:"name"`
	Server      string   `json:"server"`
	Protocol    string   `json:"protocol"`
	RecordType  string   `json:"record_type"`
	Samples     int      `json:"samples"`
	SuccessRate float64  `json:"success_rate"`
	AvgMs       *float64 `json:"avg_ms"`
	P95Ms       *float64 `json:"p95_ms"`
}

func buildDNSRanking(rows []model.DNSMetric, tmap map[int64]model.Target) []dnsRankItem {
	byTarget := make(map[int64][]model.DNSMetric)
	for _, r := range rows {
		byTarget[r.TargetID] = append(byTarget[r.TargetID], r)
	}
	out := make([]dnsRankItem, 0, len(byTarget))
	for tid, list := range byTarget {
		t := tmap[tid]
		var okCnt int
		lats := make([]float64, 0, len(list))
		var sum float64
		for _, m := range list {
			if m.Success {
				okCnt++
				if m.LatencyMs != nil {
					lats = append(lats, *m.LatencyMs)
					sum += *m.LatencyMs
				}
			}
		}
		item := dnsRankItem{
			TargetID:    tid,
			Name:        t.Name,
			Server:      list[len(list)-1].Server,
			Protocol:    list[len(list)-1].Protocol,
			RecordType:  list[len(list)-1].RecordType,
			Samples:     len(list),
			SuccessRate: math.Round(float64(okCnt)/float64(len(list))*10000) / 100,
		}
		if len(lats) > 0 {
			sort.Float64s(lats)
			avg := math.Round(sum/float64(len(lats))*100) / 100
			p95 := math.Round(probe.PercentileSorted(lats, 95)*100) / 100
			item.AvgMs = &avg
			item.P95Ms = &p95
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AvgMs == nil {
			return false
		}
		if out[j].AvgMs == nil {
			return true
		}
		return *out[i].AvgMs < *out[j].AvgMs
	})
	return out
}

func (s *Server) handleICMPMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fromMs, toMs, rng := parseTimeRange(r)

	idsParam := strings.TrimSpace(r.URL.Query().Get("target_ids"))
	singleIDStr := strings.TrimSpace(r.URL.Query().Get("target_id"))

	var ids []int64
	if idsParam != "" {
		for _, p := range strings.Split(idsParam, ",") {
			if n, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil && n > 0 {
				ids = append(ids, n)
			}
		}
	} else if singleIDStr != "" {
		if n, err := strconv.ParseInt(singleIDStr, 10, 64); err == nil && n > 0 {
			ids = []int64{n}
		}
	}

	var rows []model.ICMPMetric
	var err error
	source := "raw"
	if toMs-fromMs > 24*3600_000 {
		gran := "5m"
		if toMs-fromMs > 7*24*3600_000 {
			gran = "1h"
		}
		var rollups []model.MetricRollup
		if len(ids) == 1 {
			rollups, err = s.st.QueryRollups(ctx, gran, ids[0], fromMs, toMs)
		} else {
			allRu, e := s.st.QueryRollups(ctx, gran, 0, fromMs, toMs)
			err = e
			if len(ids) > 0 {
				want := make(map[int64]bool, len(ids))
				for _, id := range ids {
					want[id] = true
				}
				for _, ru := range allRu {
					if want[ru.TargetID] {
						rollups = append(rollups, ru)
					}
				}
			} else {
				rollups = allRu
			}
		}
		if err == nil && len(rollups) > 0 {
			source = "rollup_" + gran
			for _, ru := range rollups {
				if ru.ProbeType != "icmp" {
					continue
				}
				wSent := max(ru.SampleCount, 1) * 100
				wRecv := int(math.Round((100.0 - ru.AvgLoss) * float64(max(ru.SampleCount, 1))))
				rows = append(rows, model.ICMPMetric{
					TargetID:  ru.TargetID,
					TS:        ru.BucketTS,
					Sent:      wSent,
					Received:  max(wRecv, 0),
					LossRate:  ru.AvgLoss,
					MinRTT:    ru.MinRTT,
					MaxRTT:    ru.MaxRTT,
					AvgRTT:    ru.AvgRTT,
					MedianRTT: ru.MedianRTT,
					Jitter:    ru.AvgJitter,
				})
			}
		}
	}
	if len(rows) == 0 {
		rows, err = s.st.QueryICMPMetricsMulti(ctx, ids, fromMs, toMs)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	// Group by target so frontend can easily render multi-target overlays or SmokePing series
	byTarget := make(map[int64][]model.ICMPMetric)
	for _, m := range rows {
		byTarget[m.TargetID] = append(byTarget[m.TargetID], m)
	}

	summaries := make(map[int64]model.ICMPWindowSummary, len(byTarget))
	for tid, list := range byTarget {
		summaries[tid] = probe.ComputeICMPWindowSummary(list)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"range":     rng,
		"source":    source,
		"from_ms":   fromMs,
		"to_ms":     toMs,
		"series":    byTarget,
		"summaries": summaries,
		"overall":   probe.ComputeICMPWindowSummary(rows),
	})
}

func (s *Server) handleTCPMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fromMs, toMs, rng := parseTimeRange(r)
	tid, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)

	rows, err := s.st.QueryTCPMetrics(ctx, tid, fromMs, toMs, 5000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	errBreakdown := map[string]int{}
	var okCnt int
	var lats []float64
	for _, m := range rows {
		if m.Success {
			okCnt++
			if m.ConnectMs != nil {
				lats = append(lats, *m.ConnectMs)
			}
		} else {
			errBreakdown[m.ErrorType]++
		}
	}
	var sr *float64
	var avgMs, p95Ms *float64
	if len(rows) > 0 {
		v := math.Round(float64(okCnt)/float64(len(rows))*10000) / 100
		sr = &v
	}
	if len(lats) > 0 {
		sort.Float64s(lats)
		var sum float64
		for _, v := range lats {
			sum += v
		}
		a := math.Round(sum/float64(len(lats))*100) / 100
		p := math.Round(probe.PercentileSorted(lats, 95)*100) / 100
		avgMs = &a
		p95Ms = &p
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"range":   rng,
		"from_ms": fromMs,
		"to_ms":   toMs,
		"records": rows,
		"summary": map[string]any{
			"total":           len(rows),
			"success":         okCnt,
			"success_rate":    sr,
			"avg_connect_ms":  avgMs,
			"p95_connect_ms":  p95Ms,
			"error_breakdown": errBreakdown,
		},
	})
}

func (s *Server) handleDNSMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fromMs, toMs, rng := parseTimeRange(r)
	tid, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)

	targets, _ := s.st.ListTargets(ctx)
	tmap := make(map[int64]model.Target, len(targets))
	for _, t := range targets {
		tmap[t.ID] = t
	}

	rows, err := s.st.QueryDNSMetrics(ctx, tid, fromMs, toMs, 5000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	rcodeBreakdown := map[string]int{}
	var okCnt, changeCnt int
	for _, m := range rows {
		rcodeBreakdown[m.RCode]++
		if m.Success {
			okCnt++
		}
		if m.AnswerChanged {
			changeCnt++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"range":           rng,
		"from_ms":         fromMs,
		"to_ms":           toMs,
		"records":         rows,
		"ranking":         buildDNSRanking(rows, tmap),
		"rcode_breakdown": rcodeBreakdown,
		"summary": map[string]any{
			"total":          len(rows),
			"success":        okCnt,
			"answer_changes": changeCnt,
		},
	})
}

func (s *Server) handleHTTPMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fromMs, toMs, rng := parseTimeRange(r)
	tid, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)

	rows, err := s.st.QueryHTTPMetrics(ctx, tid, fromMs, toMs, 5000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	catBreakdown := map[string]int{}
	var okCnt int
	var dnsSum, tcpSum, tlsSum, ttfbSum, dlSum, totSum float64
	for _, m := range rows {
		if m.Success {
			okCnt++
			dnsSum += m.DNSMs
			tcpSum += m.TCPMs
			tlsSum += m.TLSMs
			ttfbSum += m.TTFBMs
			dlSum += m.DownloadMs
			totSum += m.TotalMs
		} else {
			catBreakdown[m.ErrorCategory]++
		}
	}

	avgStages := map[string]float64{}
	if okCnt > 0 {
		f := float64(okCnt)
		avgStages["dns_ms"] = math.Round(dnsSum/f*100) / 100
		avgStages["tcp_ms"] = math.Round(tcpSum/f*100) / 100
		avgStages["tls_ms"] = math.Round(tlsSum/f*100) / 100
		avgStages["ttfb_ms"] = math.Round(ttfbSum/f*100) / 100
		avgStages["download_ms"] = math.Round(dlSum/f*100) / 100
		avgStages["total_ms"] = math.Round(totSum/f*100) / 100
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"range":           rng,
		"from_ms":         fromMs,
		"to_ms":           toMs,
		"records":         rows,
		"avg_stages":      avgStages,
		"error_breakdown": catBreakdown,
		"summary": map[string]any{
			"total":   len(rows),
			"success": okCnt,
		},
	})
}

func (s *Server) handleExportReport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fromMs, toMs, rng := parseTimeRange(r)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}

	targets, _ := s.st.ListTargets(ctx)
	tmap := make(map[int64]model.Target, len(targets))
	for _, t := range targets {
		tmap[t.ID] = t
	}
	icmpRows, _ := s.st.QueryICMPMetrics(ctx, 0, fromMs, toMs, 50000)
	incidents, _ := s.st.ListIncidents(ctx, "all", fromMs, toMs, 500)

	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="homenet-report-%s.json"`, rng))
		writeJSON(w, http.StatusOK, map[string]any{
			"generated_at": time.Now().Format(time.RFC3339),
			"range":        rng,
			"from_ms":      fromMs,
			"to_ms":        toMs,
			"overall_icmp": probe.ComputeICMPWindowSummary(icmpRows),
			"incidents":    incidents,
			"sample_count": len(icmpRows),
		})
		return
	}

	// CSV per-target quality summary
	byTarget := make(map[int64][]model.ICMPMetric)
	for _, m := range icmpRows {
		byTarget[m.TargetID] = append(byTarget[m.TargetID], m)
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="homenet-quality-%s.csv"`, rng))
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"目标名称", "分组", "地址", "协议族", "探测周期数", "可用率(%)", "丢包率(%)",
		"平均时延(ms)", "中位数(ms)", "P95(ms)", "P99(ms)", "平均抖动(ms)",
	})
	for _, t := range targets {
		if t.ProbeType != "icmp" {
			continue
		}
		sum := probe.ComputeICMPWindowSummary(byTarget[t.ID])
		_ = cw.Write([]string{
			safeCSVCell(t.Name), safeCSVCell(t.GroupName), safeCSVCell(t.Address), t.IPVersion,
			strconv.Itoa(sum.SampleCycles),
			fmtOptFloat(sum.Availability), fmtOptFloat(sum.LossRate),
			fmtOptFloat(sum.AvgRTT), fmtOptFloat(sum.MedianRTT),
			fmtOptFloat(sum.P95RTT), fmtOptFloat(sum.P99RTT), fmtOptFloat(sum.AvgJitter),
		})
	}
	cw.Flush()
}

func fmtOptFloat(f *float64) string {
	if f == nil {
		return "数据不足"
	}
	return fmt.Sprintf("%.2f", *f)
}
