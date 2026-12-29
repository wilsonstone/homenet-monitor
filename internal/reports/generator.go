package reports

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/store"
)

type Generator struct {
	st store.Store
}

func NewGenerator(st store.Store) *Generator {
	return &Generator{st: st}
}

// DefaultWindow returns standard time bounds for daily, weekly, monthly, or isp_ticket reports.
func DefaultWindow(reportType string, now time.Time) (fromMs, toMs int64, title string) {
	toMs = now.UnixMilli()
	switch reportType {
	case "daily":
		fromMs = now.Add(-24 * time.Hour).UnixMilli()
		title = fmt.Sprintf("家庭宽带网络质量日报（%s）", now.Format("2006-01-02"))
	case "weekly":
		fromMs = now.Add(-7 * 24 * time.Hour).UnixMilli()
		title = fmt.Sprintf("家庭宽带网络质量周报（%s ~ %s）", now.Add(-7*24*time.Hour).Format("01-02"), now.Format("01-02"))
	case "monthly":
		fromMs = now.Add(-30 * 24 * time.Hour).UnixMilli()
		title = fmt.Sprintf("家庭宽带网络质量月报（%s ~ %s）", now.Add(-30*24*time.Hour).Format("2006-01-02"), now.Format("2006-01-02"))
	case "isp_ticket":
		fromMs = now.Add(-24 * time.Hour).UnixMilli()
		title = fmt.Sprintf("宽带运营商报障客观数据报告（%s）", now.Format("2006-01-02 15:04"))
	default:
		fromMs = now.Add(-24 * time.Hour).UnixMilli()
		title = fmt.Sprintf("家庭宽带网络质量报告（%s）", now.Format("2006-01-02"))
	}
	return fromMs, toMs, title
}

// Generate computes a full real-data periodic or ISP-ticket report and optionally persists it.
func (g *Generator) Generate(ctx context.Context, reportType string, fromMs, toMs int64, persist bool) (model.QualityReport, error) {
	now := time.Now()
	if reportType == "" {
		reportType = "daily"
	}
	defFrom, defTo, title := DefaultWindow(reportType, now)
	if fromMs <= 0 || toMs <= fromMs {
		fromMs, toMs = defFrom, defTo
	}

	targets, err := g.st.ListTargets(ctx)
	if err != nil {
		return model.QualityReport{}, err
	}
	targetMap := make(map[int64]model.Target, len(targets))
	for _, t := range targets {
		targetMap[t.ID] = t
	}

	cur := g.computeWindowStats(ctx, targets, targetMap, fromMs, toMs)
	// Previous equal-length window for period-over-period delta
	span := toMs - fromMs
	prev := g.computeWindowStats(ctx, targets, targetMap, fromMs-span, fromMs)

	delta := map[string]any{
		"has_prev_data": prev.sampleCycles > 0,
	}
	if prev.sampleCycles > 0 && cur.sampleCycles > 0 {
		delta["availability_diff_pct"] = round2(cur.availability - prev.availability)
		delta["loss_diff_pct"] = round2(cur.lossRate - prev.lossRate)
		delta["incident_diff"] = cur.incidentCount - prev.incidentCount
		if cur.avgRTT != nil && prev.avgRTT != nil {
			delta["avg_rtt_diff_ms"] = round2(*cur.avgRTT - *prev.avgRTT)
		}
	}

	// Speedtest summary in window
	speeds, _ := g.st.ListSpeedtestResults(ctx, fromMs, toMs, 200)
	speedSummary := summarizeSpeedtests(speeds)

	// Route change count & recent MTR traces (vital for ISP ticket mode)
	traces, _ := g.st.ListRouteTraces(ctx, 0, "", 60)
	routeChanges := 0
	var mtrEvidence []map[string]any
	for _, tr := range traces {
		if tr.TS < fromMs || tr.TS > toMs {
			continue
		}
		if tr.PathChanged {
			routeChanges++
		}
		if len(mtrEvidence) < 5 {
			mtrEvidence = append(mtrEvidence, map[string]any{
				"ts":            tr.TS,
				"target_name":   tr.TargetName,
				"address":       tr.Address,
				"resolved_ip":   tr.ResolvedIP,
				"protocol":      tr.Protocol,
				"ip_version":    tr.IPVersion,
				"total_hops":    tr.TotalHops,
				"reached":       tr.Reached,
				"dest_avg_ms":   tr.DestAvgMs,
				"dest_loss_pct": tr.DestLossRate,
				"path_changed":  tr.PathChanged,
				"asn_path":      tr.Analysis.ASNPath,
				"hops":          tr.Hops,
			})
		}
	}

	// Optimization suggestions based strictly on real observed metrics
	recs := buildRecommendations(cur, speedSummary, routeChanges)

	data := map[string]any{
		"summary": map[string]any{
			"sample_cycles":           cur.sampleCycles,
			"availability_pct":        cur.availability,
			"monitoring_coverage_pct": cur.coveragePct,
			"probe_gap_note":          cur.probeGapNote,
			"total_outage_sec":        cur.totalOutageSec,
			"max_outage_sec":          cur.maxOutageSec,
			"incident_count":          cur.incidentCount,
			"avg_rtt_ms":              cur.avgRTT,
			"p95_rtt_ms":              cur.p95RTT,
			"p99_rtt_ms":              cur.p99RTT,
			"avg_loss_pct":            cur.lossRate,
			"avg_jitter_ms":           cur.avgJitter,
			"route_change_count":      routeChanges,
		},
		"period_delta":         delta,
		"speedtest_summary":    speedSummary,
		"worst_targets":        cur.worstTargets,
		"evening_peak":         cur.eveningPeak,
		"isp_comparison":       cur.ispComparison,
		"ipv4_vs_ipv6":         cur.ipVersionComp,
		"dns_summary":          cur.dnsSummary,
		"fault_classification": cur.faultBreakdown,
		"recommendations":      recs,
		// ISP Ticket specific objective evidence
		"gateway_control":   cur.gatewayControl,
		"external_targets":  cur.externalTargets,
		"incident_timeline": cur.incidentTimeline,
		"mtr_evidence":      mtrEvidence,
	}

	codePrefix := map[string]string{
		"daily":      "RPT-DAY",
		"weekly":     "RPT-WK",
		"monthly":    "RPT-MON",
		"isp_ticket": "RPT-ISP",
	}[reportType]
	if codePrefix == "" {
		codePrefix = "RPT"
	}

	rep := model.QualityReport{
		ReportCode:  fmt.Sprintf("%s-%s", codePrefix, now.Format("20060102-150405")),
		ReportType:  reportType,
		Title:       title,
		FromMs:      fromMs,
		ToMs:        toMs,
		GeneratedAt: now.UnixMilli(),
		Data:        data,
	}
	if persist {
		if err := g.st.InsertQualityReport(ctx, &rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

type windowStats struct {
	sampleCycles     int
	availability     float64
	coveragePct      float64
	probeGapNote     string
	totalOutageSec   int64
	maxOutageSec     int64
	incidentCount    int
	avgRTT           *float64
	p95RTT           *float64
	p99RTT           *float64
	lossRate         float64
	avgJitter        *float64
	worstTargets     []map[string]any
	eveningPeak      map[string]any
	ispComparison    []map[string]any
	ipVersionComp    []map[string]any
	dnsSummary       map[string]any
	faultBreakdown   map[string]int
	gatewayControl   map[string]any
	externalTargets  []map[string]any
	incidentTimeline []map[string]any
}

func (g *Generator) computeWindowStats(ctx context.Context, targets []model.Target, targetMap map[int64]model.Target, fromMs, toMs int64) windowStats {
	spanMs := toMs - fromMs
	var icmpRows []model.ICMPMetric
	if spanMs > 48*3600_000 {
		gran := "5m"
		if spanMs > 7*24*3600_000 {
			gran = "1h"
		}
		if rollups, err := g.st.QueryRollups(ctx, gran, 0, fromMs, toMs); err == nil && len(rollups) > 0 {
			for _, ru := range rollups {
				if ru.ProbeType != "icmp" {
					continue
				}
				t := targetMap[ru.TargetID]
				ipVer := t.IPVersion
				if ipVer == "" || ipVer == "auto" {
					ipVer = "ipv4"
				}
				wSent := max(ru.SampleCount, 1) * 100
				wRecv := max(int(math.Round((100.0-ru.AvgLoss)*float64(max(ru.SampleCount, 1)))), 0)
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
		}
	}
	if len(icmpRows) == 0 {
		icmpRows, _ = g.st.QueryICMPMetrics(ctx, 0, fromMs, toMs, 50000)
	}
	dnsRows, _ := g.st.QueryDNSMetrics(ctx, 0, fromMs, toMs, 10000)
	incidents, _ := g.st.ListIncidents(ctx, "all", fromMs, toMs, 300)

	// Filter out active load-test tagged samples from baseline quality stats
	cleanICMP := make([]model.ICMPMetric, 0, len(icmpRows))
	for _, r := range icmpRows {
		if !r.LoadTestTag {
			cleanICMP = append(cleanICMP, r)
		}
	}
	if len(cleanICMP) == 0 {
		cleanICMP = icmpRows
	}

	overall := probe.ComputeICMPWindowSummary(cleanICMP)

	// Monitoring coverage: distinct 5-minute buckets with ANY sample vs total 5-minute buckets in window
	const bucketMs = int64(5 * 60_000)
	totalBuckets := max(int((toMs-fromMs)/bucketMs), 1)
	seenBuckets := make(map[int64]bool)
	for _, r := range cleanICMP {
		seenBuckets[r.TS/bucketMs] = true
	}
	cov := math.Min(100.0, round2(float64(len(seenBuckets))/float64(totalBuckets)*100.0))
	gapNote := "探针运行连续，无显著监测盲区"
	if len(seenBuckets) == 0 {
		gapNote = "当前时间段内无探针采集样本（探针离线或未部署，不判定为宽带中断）"
	} else if cov < 95 {
		gapNote = fmt.Sprintf("有效监测覆盖率 %.1f%%，缺失时段代表探针离线/重启/刚部署，与实际宽带中断严格区分", cov)
	}

	// Incidents & outage duration (strictly exclude L1 probe_self anomalies from network fault stats)
	var totalOut, maxOut int64
	networkIncCount := 0
	faultBreak := make(map[string]int)
	timeline := make([]map[string]any, 0, len(incidents))
	for _, inc := range incidents {
		if inc.FaultType == "probe_self" {
			continue
		}
		networkIncCount++
		dur := inc.DurationSec
		if inc.Status == "open" {
			dur = max((toMs-inc.StartedAt)/1000, 1)
		}
		// Only count actual network outages (not single external site) in outage totals
		if inc.FaultType == "wan_or_isp" || inc.FaultType == "local_network" {
			totalOut += dur
			if dur > maxOut {
				maxOut = dur
			}
		}
		faultBreak[inc.FaultType]++
		timeline = append(timeline, map[string]any{
			"event_code":   inc.EventCode,
			"started_at":   inc.StartedAt,
			"resolved_at":  inc.ResolvedAt,
			"duration_sec": dur,
			"fault_type":   inc.FaultType,
			"likely_layer": inc.LikelyLayer,
			"title":        inc.Title,
			"confidence":   inc.Confidence,
			"status":       inc.Status,
		})
	}

	// Per-target stats for worst targets, gateway control & external comparison
	byTarget := make(map[int64][]model.ICMPMetric)
	var dayRows, peakRows []model.ICMPMetric
	byISP := make(map[string][]model.ICMPMetric)
	byIPVer := make(map[string][]model.ICMPMetric)

	for _, r := range cleanICMP {
		byTarget[r.TargetID] = append(byTarget[r.TargetID], r)
		hr := time.UnixMilli(r.TS).Hour()
		if hr >= 19 && hr < 23 {
			peakRows = append(peakRows, r)
		} else if hr >= 9 && hr < 18 {
			dayRows = append(dayRows, r)
		}
		t := targetMap[r.TargetID]
		switch t.GroupName {
		case "国内电信", "国内移动", "国内联通", "运营商接入网", "运营商省网":
			byISP[t.GroupName] = append(byISP[t.GroupName], r)
		}
		ver := r.IPVersion
		if ver == "" {
			ver = "ipv4"
		}
		byIPVer[ver] = append(byIPVer[ver], r)
	}

	type targetRank struct {
		name    string
		address string
		group   string
		loss    float64
		avgRTT  float64
		p95RTT  *float64
		avail   float64
		cycles  int
	}
	var allRanks []targetRank
	var gwRows []model.ICMPMetric
	var extTargets []map[string]any

	for tid, rows := range byTarget {
		t := targetMap[tid]
		s := probe.ComputeICMPWindowSummary(rows)
		avgVal := 0.0
		if s.AvgRTT != nil {
			avgVal = *s.AvgRTT
		}
		if t.GroupName == "家庭路由器" || t.GroupName == "家庭局域网" {
			gwRows = append(gwRows, rows...)
		} else {
			allRanks = append(allRanks, targetRank{
				name: t.Name, address: t.Address, group: t.GroupName,
				loss: derefFloat(s.LossRate), avgRTT: avgVal, p95RTT: s.P95RTT, avail: derefFloat(s.Availability), cycles: s.SampleCycles,
			})
			if t.IsCore || len(extTargets) < 8 {
				extTargets = append(extTargets, map[string]any{
					"name":         t.Name,
					"address":      t.Address,
					"group":        t.GroupName,
					"cycles":       s.SampleCycles,
					"availability": s.Availability,
					"loss_pct":     s.LossRate,
					"avg_rtt_ms":   s.AvgRTT,
					"p95_rtt_ms":   s.P95RTT,
				})
			}
		}
	}
	sort.Slice(allRanks, func(i, j int) bool {
		if allRanks[i].loss != allRanks[j].loss {
			return allRanks[i].loss > allRanks[j].loss
		}
		return allRanks[i].avgRTT > allRanks[j].avgRTT
	})
	worst := make([]map[string]any, 0, 5)
	for i := 0; i < len(allRanks) && i < 5; i++ {
		r := allRanks[i]
		worst = append(worst, map[string]any{
			"name":         r.name,
			"address":      r.address,
			"group":        r.group,
			"cycles":       r.cycles,
			"availability": r.avail,
			"loss_pct":     r.loss,
			"avg_rtt_ms":   round2(r.avgRTT),
			"p95_rtt_ms":   r.p95RTT,
		})
	}

	gwSum := probe.ComputeICMPWindowSummary(gwRows)
	gwControl := map[string]any{
		"has_data":     gwSum.SampleCycles > 0,
		"cycles":       gwSum.SampleCycles,
		"availability": gwSum.Availability,
		"loss_pct":     gwSum.LossRate,
		"avg_rtt_ms":   gwSum.AvgRTT,
		"p95_rtt_ms":   gwSum.P95RTT,
	}

	daySum := probe.ComputeICMPWindowSummary(dayRows)
	peakSum := probe.ComputeICMPWindowSummary(peakRows)
	eveningPeak := map[string]any{
		"peak_cycles":     peakSum.SampleCycles,
		"peak_avg_rtt_ms": peakSum.AvgRTT,
		"peak_loss_pct":   peakSum.LossRate,
		"day_cycles":      daySum.SampleCycles,
		"day_avg_rtt_ms":  daySum.AvgRTT,
		"day_loss_pct":    daySum.LossRate,
	}

	ispComp := make([]map[string]any, 0, len(byISP))
	for k, rows := range byISP {
		s := probe.ComputeICMPWindowSummary(rows)
		ispComp = append(ispComp, map[string]any{
			"label": k, "cycles": s.SampleCycles, "availability": s.Availability,
			"avg_rtt_ms": s.AvgRTT, "p95_rtt_ms": s.P95RTT, "loss_pct": s.LossRate,
		})
	}

	ipComp := make([]map[string]any, 0, len(byIPVer))
	for k, rows := range byIPVer {
		s := probe.ComputeICMPWindowSummary(rows)
		ipComp = append(ipComp, map[string]any{
			"label": k, "cycles": s.SampleCycles, "availability": s.Availability,
			"avg_rtt_ms": s.AvgRTT, "p95_rtt_ms": s.P95RTT, "loss_pct": s.LossRate, "avg_jitter_ms": s.AvgJitter,
		})
	}

	// DNS summary
	dnsOK := 0
	dnsSumMs := 0.0
	for _, d := range dnsRows {
		if d.Success {
			dnsOK++
			if d.LatencyMs != nil {
				dnsSumMs += *d.LatencyMs
			}
		}
	}
	var dnsRate, dnsAvg any
	if len(dnsRows) > 0 {
		dnsRate = round2(float64(dnsOK) / float64(len(dnsRows)) * 100)
		if dnsOK > 0 {
			dnsAvg = round2(dnsSumMs / float64(dnsOK))
		}
	}
	dnsSummary := map[string]any{
		"total":        len(dnsRows),
		"success_rate": dnsRate,
		"avg_ms":       dnsAvg,
		"failed":       len(dnsRows) - dnsOK,
	}

	return windowStats{
		sampleCycles:     overall.SampleCycles,
		availability:     derefFloat(overall.Availability),
		coveragePct:      cov,
		probeGapNote:     gapNote,
		totalOutageSec:   totalOut,
		maxOutageSec:     maxOut,
		incidentCount:    networkIncCount,
		avgRTT:           overall.AvgRTT,
		p95RTT:           overall.P95RTT,
		p99RTT:           overall.P99RTT,
		lossRate:         derefFloat(overall.LossRate),
		avgJitter:        overall.AvgJitter,
		worstTargets:     worst,
		eveningPeak:      eveningPeak,
		ispComparison:    ispComp,
		ipVersionComp:    ipComp,
		dnsSummary:       dnsSummary,
		faultBreakdown:   faultBreak,
		gatewayControl:   gwControl,
		externalTargets:  extTargets,
		incidentTimeline: timeline,
	}
}

func summarizeSpeedtests(list []model.SpeedtestResult) map[string]any {
	var dSum, uSum, dCompSum, uCompSum float64
	var cnt, dCompCnt, uCompCnt int
	var latestGrade string
	for _, r := range list {
		if r.ErrorMsg != "" || r.DeferredReason != "" {
			continue
		}
		if r.DownloadMbps > 0 {
			dSum += r.DownloadMbps
			uSum += r.UploadMbps
			cnt++
		}
		if r.DownCompliancePct != nil {
			dCompSum += *r.DownCompliancePct
			dCompCnt++
		}
		if r.UpCompliancePct != nil {
			uCompSum += *r.UpCompliancePct
			uCompCnt++
		}
		if latestGrade == "" && r.BufferbloatGrade != "" {
			latestGrade = r.BufferbloatGrade
		}
	}
	if cnt == 0 {
		return map[string]any{"has_data": false, "count": 0}
	}
	var dc, uc any
	if dCompCnt > 0 {
		dc = round2(dCompSum / float64(dCompCnt))
	}
	if uCompCnt > 0 {
		uc = round2(uCompSum / float64(uCompCnt))
	}
	return map[string]any{
		"has_data":            true,
		"count":               cnt,
		"avg_down_mbps":       round2(dSum / float64(cnt)),
		"avg_up_mbps":         round2(uSum / float64(cnt)),
		"down_compliance_pct": dc,
		"up_compliance_pct":   uc,
		"bufferbloat_grade":   latestGrade,
	}
}

func buildRecommendations(cur windowStats, speed map[string]any, routeChanges int) []string {
	var recs []string
	if cur.sampleCycles == 0 {
		return []string{"当前周期内暂无有效监测样本，请确认探针持续运行并启用核心监测目标。"}
	}
	if cur.lossRate >= 2.0 {
		recs = append(recs, fmt.Sprintf("周期平均丢包率偏高（%.2f%%），建议对照本地网关数据排除网线/光猫问题后，导出「运营商报障报告」提交宽带客服核查线路光衰与上联端口。", cur.lossRate))
	}
	if cur.totalOutageSec > 0 {
		recs = append(recs, fmt.Sprintf("周期内检测到宽带/网关累计中断 %d 秒（最长单次 %d 秒），建议在「故障中心」导出对应事件的 MTR 现场取证包留档。", cur.totalOutageSec, cur.maxOutageSec))
	}
	if routeChanges >= 2 {
		recs = append(recs, fmt.Sprintf("周期内检测到 %d 次核心路径变更，建议在「路由分析」对比历史路径 Diff，确认是否存在运营商绕行或跨网拥塞。", routeChanges))
	}
	if has, _ := speed["has_data"].(bool); has {
		if dc, ok := speed["down_compliance_pct"].(float64); ok && dc < 80 {
			recs = append(recs, fmt.Sprintf("实测下载带宽达标率仅 %.1f%%（低于 80%%），建议在光猫桥接/有线直连环境下复测并留存早晚高峰测速证据。", dc))
		}
		if g, _ := speed["bufferbloat_grade"].(string); g == "C" || g == "D" || g == "F" {
			recs = append(recs, fmt.Sprintf("Bufferbloat 评级为 %s，建议在路由器/OpenWrt 启用 SQM (CAKE / FQ-CoDel) 以消除上传/下载满载时的延迟飙升。", g))
		}
	}
	if len(recs) == 0 {
		recs = append(recs, "本周期家庭宽带整体运行平稳，各项时延、丢包与 DNS 指标均处于健康区间，无需额外干预。")
	}
	return recs
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func derefFloat(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}
