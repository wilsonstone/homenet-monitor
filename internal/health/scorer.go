package health

import (
	"fmt"
	"math"

	"homenet-monitor/internal/model"
)

type DimensionScore struct {
	Key            string   `json:"key"`
	Name           string   `json:"name"`
	Weight         float64  `json:"weight"` // nominal weight (0..100)
	Score          *float64 `json:"score"`  // 0..100, nil if insufficient data
	WeightedImpact float64  `json:"weighted_impact"`
	DataSufficient bool     `json:"data_sufficient"`
	Formula        string   `json:"formula"`
	Detail         string   `json:"detail"`
	DeductionNote  string   `json:"deduction_note"`
}

type ScoreReport struct {
	Score          *float64         `json:"score"` // nil if overall data is insufficient
	Grade          string           `json:"grade"` // 优秀 / 良好 / 一般 / 较差 / 严重异常 / 数据不足
	DataSufficient bool             `json:"data_sufficient"`
	Summary        string           `json:"summary"`
	Dimensions     []DimensionScore `json:"dimensions"`
}

// Input aggregates observed metrics in the requested window.
type Input struct {
	Targets     map[int64]model.Target
	ICMPMetrics []model.ICMPMetric
	TCPMetrics  []model.TCPMetric
	DNSMetrics  []model.DNSMetric
	HTTPMetrics []model.HTTPMetric
}

// Calculate computes an explainable 0-100 Network Health Score.
// Missing data is never treated as 100% healthy.
func Calculate(in Input) ScoreReport {
	dims := make([]DimensionScore, 0, 6)

	// 1. Network Availability (30%) — across ICMP + TCP
	availDim := scoreAvailability(in)
	dims = append(dims, availDim)

	// 2. Packet Loss (25%) — across ICMP
	lossDim := scorePacketLoss(in)
	dims = append(dims, lossDim)

	// 3. Latency (15%) — normalized against group baselines (LAN/Domestic/International)
	latDim := scoreLatency(in)
	dims = append(dims, latDim)

	// 4. Jitter (10%) — ICMP jitter
	jitDim := scoreJitter(in)
	dims = append(dims, jitDim)

	// 5. DNS Quality (10%)
	dnsDim := scoreDNS(in)
	dims = append(dims, dnsDim)

	// 6. HTTP/Application Quality (10%)
	httpDim := scoreHTTP(in)
	dims = append(dims, httpDim)

	var activeWeight float64
	var weightedSum float64
	for i := range dims {
		if dims[i].DataSufficient && dims[i].Score != nil {
			activeWeight += dims[i].Weight
			weightedSum += (*dims[i].Score) * dims[i].Weight
		}
	}

	if activeWeight < 30 {
		return ScoreReport{
			Score:          nil,
			Grade:          "数据不足",
			DataSufficient: false,
			Summary:        "当前时间范围内采集到的有效探测样本不足，暂无法生成可靠健康评分。",
			Dimensions:     dims,
		}
	}

	total := math.Round((weightedSum/activeWeight)*10) / 10
	for i := range dims {
		if dims[i].DataSufficient && dims[i].Score != nil {
			dims[i].WeightedImpact = math.Round(((*dims[i].Score)*dims[i].Weight/activeWeight)*10) / 10
		}
	}

	grade := gradeFor(total)
	summary := fmt.Sprintf("基于 %.0f%% 有效权重维度计算，综合网络质量评级为「%s」。", activeWeight, grade)
	return ScoreReport{
		Score:          &total,
		Grade:          grade,
		DataSufficient: true,
		Summary:        summary,
		Dimensions:     dims,
	}
}

func gradeFor(score float64) string {
	switch {
	case score >= 90:
		return "优秀"
	case score >= 80:
		return "良好"
	case score >= 70:
		return "一般"
	case score >= 60:
		return "较差"
	default:
		return "严重异常"
	}
}

func scoreAvailability(in Input) DimensionScore {
	d := DimensionScore{
		Key:     "availability",
		Name:    "网络可用率",
		Weight:  30,
		Formula: "有效周期成功数 / 总周期数 × 100%（低于99%加速扣分）",
	}
	var total, okCount int
	for _, m := range in.ICMPMetrics {
		total++
		if m.Received > 0 {
			okCount++
		}
	}
	for _, m := range in.TCPMetrics {
		total++
		if m.Success {
			okCount++
		}
	}
	if total == 0 {
		d.Detail = "无可用性探测样本"
		d.DeductionNote = "数据不足（未计入扣分）"
		return d
	}
	avail := float64(okCount) / float64(total) * 100.0
	var s float64
	switch {
	case avail >= 99.9:
		s = 100
	case avail >= 99.0:
		s = 90 + (avail-99.0)/0.9*10
	case avail >= 95.0:
		s = 60 + (avail-95.0)/4.0*30
	default:
		s = math.Max(0, avail/95.0*60)
	}
	s = math.Round(s*10) / 10
	d.Score = &s
	d.DataSufficient = true
	d.Detail = fmt.Sprintf("周期可用率 %.2f%% (%d/%d)", avail, okCount, total)
	if s < 100 {
		d.DeductionNote = fmt.Sprintf("存在 %d 个不可达周期，扣 %.1f 分", total-okCount, 100-s)
	} else {
		d.DeductionNote = "无扣分"
	}
	return d
}

func scorePacketLoss(in Input) DimensionScore {
	d := DimensionScore{
		Key:     "packet_loss",
		Name:    "丢包率",
		Weight:  25,
		Formula: "总丢包数 / 总发包数 × 100%（0%满分，0-2%扣0-25分，2-10%扣25-70分）",
	}
	var sent, recv int
	for _, m := range in.ICMPMetrics {
		sent += m.Sent
		recv += m.Received
	}
	if sent == 0 {
		d.Detail = "无 ICMP 发包样本"
		d.DeductionNote = "数据不足"
		return d
	}
	loss := float64(sent-recv) / float64(sent) * 100.0
	var s float64
	switch {
	case loss <= 0.05:
		s = 100
	case loss <= 2.0:
		s = 100 - (loss/2.0)*25
	case loss <= 10.0:
		s = 75 - ((loss-2.0)/8.0)*45
	default:
		s = math.Max(0, 30-(loss-10.0)*2)
	}
	s = math.Round(s*10) / 10
	d.Score = &s
	d.DataSufficient = true
	d.Detail = fmt.Sprintf("综合丢包率 %.2f%% (%d/%d 包丢失)", loss, sent-recv, sent)
	if s < 100 {
		d.DeductionNote = fmt.Sprintf("丢包率 %.2f%% 导致本项扣 %.1f 分", loss, 100-s)
	} else {
		d.DeductionNote = "无丢包"
	}
	return d
}

func groupLatencyBaseline(groupName string) float64 {
	switch groupName {
	case "家庭局域网", "家庭路由器", "光猫":
		return 5.0
	case "运营商接入网", "运营商省网":
		return 20.0
	case "国内电信", "国内移动", "国内联通", "国内公共DNS", "国内互联网", "视频业务", "游戏业务":
		return 45.0
	case "国际公共DNS", "国际互联网", "AI服务":
		return 180.0
	default:
		return 60.0
	}
}

func scoreLatency(in Input) DimensionScore {
	d := DimensionScore{
		Key:     "latency",
		Name:    "网络时延",
		Weight:  15,
		Formula: "按目标分组基准（局域网5ms/国内45ms/国际180ms）计算实际时延与基准比值",
	}
	var ratioSum float64
	var cnt int
	var rttSum float64
	for _, m := range in.ICMPMetrics {
		if m.AvgRTT == nil {
			continue
		}
		base := 60.0
		if t, ok := in.Targets[m.TargetID]; ok {
			base = groupLatencyBaseline(t.GroupName)
		}
		ratioSum += *m.AvgRTT / base
		rttSum += *m.AvgRTT
		cnt++
	}
	if cnt == 0 {
		d.Detail = "无有效时延样本"
		d.DeductionNote = "数据不足"
		return d
	}
	avgRatio := ratioSum / float64(cnt)
	avgRTT := rttSum / float64(cnt)
	var s float64
	switch {
	case avgRatio <= 1.0:
		s = 100
	case avgRatio <= 2.0:
		s = 100 - (avgRatio-1.0)*25
	case avgRatio <= 4.0:
		s = 75 - (avgRatio-2.0)/2.0*45
	default:
		s = math.Max(0, 30-(avgRatio-4.0)*10)
	}
	s = math.Round(s*10) / 10
	d.Score = &s
	d.DataSufficient = true
	d.Detail = fmt.Sprintf("平均时延 %.1f ms（相对分组基准比值 %.2fx）", avgRTT, avgRatio)
	if s < 100 {
		d.DeductionNote = fmt.Sprintf("时延高于分组基准，扣 %.1f 分", 100-s)
	} else {
		d.DeductionNote = "处于各分组优秀基准内"
	}
	return d
}

func scoreJitter(in Input) DimensionScore {
	d := DimensionScore{
		Key:     "jitter",
		Name:    "网络抖动",
		Weight:  10,
		Formula: "相邻成功探测 RTT 绝对差平均值（≤5ms 满分，5-30ms 线性扣分，>30ms 显著扣分）",
	}
	var sum float64
	var cnt int
	for _, m := range in.ICMPMetrics {
		if m.Jitter != nil && m.Received >= 2 {
			sum += *m.Jitter
			cnt++
		}
	}
	if cnt == 0 {
		d.Detail = "无有效抖动样本"
		d.DeductionNote = "数据不足"
		return d
	}
	avgJ := sum / float64(cnt)
	var s float64
	switch {
	case avgJ <= 5.0:
		s = 100
	case avgJ <= 30.0:
		s = 100 - ((avgJ-5.0)/25.0)*40
	default:
		s = math.Max(0, 60-(avgJ-30.0)*1.5)
	}
	s = math.Round(s*10) / 10
	d.Score = &s
	d.DataSufficient = true
	d.Detail = fmt.Sprintf("平均抖动 %.2f ms", avgJ)
	if s < 100 {
		d.DeductionNote = fmt.Sprintf("抖动 %.2f ms 导致扣 %.1f 分", avgJ, 100-s)
	} else {
		d.DeductionNote = "链路时延非常平稳"
	}
	return d
}

func scoreDNS(in Input) DimensionScore {
	d := DimensionScore{
		Key:     "dns",
		Name:    "DNS 解析质量",
		Weight:  10,
		Formula: "DNS 解析成功率(70%) + 平均解析耗时评分(30%, ≤50ms 满分)",
	}
	if len(in.DNSMetrics) == 0 {
		d.Detail = "无 DNS 探测样本"
		d.DeductionNote = "数据不足"
		return d
	}
	var okCnt int
	var latSum float64
	var latCnt int
	for _, m := range in.DNSMetrics {
		if m.Success {
			okCnt++
			if m.LatencyMs != nil {
				latSum += *m.LatencyMs
				latCnt++
			}
		}
	}
	sr := float64(okCnt) / float64(len(in.DNSMetrics)) * 100.0
	latScore := 100.0
	avgLat := 0.0
	if latCnt > 0 {
		avgLat = latSum / float64(latCnt)
		if avgLat > 50 {
			latScore = math.Max(0, 100-(avgLat-50)*0.4)
		}
	} else {
		latScore = 0
	}
	s := math.Round((sr*0.7+latScore*0.3)*10) / 10
	d.Score = &s
	d.DataSufficient = true
	d.Detail = fmt.Sprintf("成功率 %.1f%%，平均解析耗时 %.1f ms", sr, avgLat)
	if s < 100 {
		d.DeductionNote = fmt.Sprintf("DNS 成功率或耗时影响，扣 %.1f 分", 100-s)
	} else {
		d.DeductionNote = "DNS 解析快速且稳定"
	}
	return d
}

func scoreHTTP(in Input) DimensionScore {
	d := DimensionScore{
		Key:     "http",
		Name:    "应用访问质量",
		Weight:  10,
		Formula: "HTTP/HTTPS 成功率(70%) + 平均首字节/总耗时评分(30%)",
	}
	if len(in.HTTPMetrics) == 0 {
		d.Detail = "无 HTTP/HTTPS 探测样本"
		d.DeductionNote = "数据不足"
		return d
	}
	var okCnt int
	var totalSum float64
	for _, m := range in.HTTPMetrics {
		if m.Success {
			okCnt++
			totalSum += m.TotalMs
		}
	}
	sr := float64(okCnt) / float64(len(in.HTTPMetrics)) * 100.0
	latScore := 100.0
	avgMs := 0.0
	if okCnt > 0 {
		avgMs = totalSum / float64(okCnt)
		if avgMs > 400 {
			latScore = math.Max(0, 100-(avgMs-400)*0.05)
		}
	} else {
		latScore = 0
	}
	s := math.Round((sr*0.7+latScore*0.3)*10) / 10
	d.Score = &s
	d.DataSufficient = true
	d.Detail = fmt.Sprintf("成功率 %.1f%%，平均总耗时 %.0f ms", sr, avgMs)
	if s < 100 {
		d.DeductionNote = fmt.Sprintf("应用访问失败或响应偏慢，扣 %.1f 分", 100-s)
	} else {
		d.DeductionNote = "应用访问顺畅"
	}
	return d
}
