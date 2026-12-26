package reports

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"html"
	"strings"
	"time"

	"homenet-monitor/internal/forensics"
	"homenet-monitor/internal/model"
)

func maybeMask(s string, mask bool) string {
	if !mask {
		return s
	}
	return forensics.MaskSensitive(s)
}

func safeCSVCell(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}

func mapGet(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asSlice(v any) []any {
	switch s := v.(type) {
	case []any:
		return s
	case []map[string]any:
		out := make([]any, len(s))
		for i := range s {
			out[i] = s[i]
		}
		return out
	case []string:
		out := make([]any, len(s))
		for i := range s {
			out[i] = s[i]
		}
		return out
	default:
		return nil
	}
}

func fmtAnyNum(v any, unit string) string {
	if v == nil {
		return "数据不足"
	}
	switch n := v.(type) {
	case float64:
		return fmt.Sprintf("%.2f%s", n, unit)
	case *float64:
		if n == nil {
			return "数据不足"
		}
		return fmt.Sprintf("%.2f%s", *n, unit)
	case int:
		return fmt.Sprintf("%d%s", n, unit)
	case int64:
		return fmt.Sprintf("%d%s", n, unit)
	default:
		return fmt.Sprintf("%v%s", v, unit)
	}
}

// RenderHTML outputs a clean, self-contained, printable Chinese HTML report (including ISP ticket evidence & inline SVG chart).
func RenderHTML(rep model.QualityReport, mask bool) string {
	esc := func(s string) string { return html.EscapeString(maybeMask(s, mask)) }
	sum := asMap(mapGet(rep.Data, "summary"))
	gw := asMap(mapGet(rep.Data, "gateway_control"))
	spd := asMap(mapGet(rep.Data, "speedtest_summary"))
	peak := asMap(mapGet(rep.Data, "evening_peak"))
	dns := asMap(mapGet(rep.Data, "dns_summary"))

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>`)
	b.WriteString(html.EscapeString(rep.Title))
	b.WriteString(`</title><style>
body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;background:#f8fafc;color:#0f172a;margin:24px;font-size:13px;line-height:1.6}
.card{background:#fff;border:1px solid #d8e2ee;border-radius:8px;padding:18px 22px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 6px} h2{font-size:15px;margin:0 0 12px;border-bottom:1px solid #e2e8f0;padding-bottom:6px;color:#0e7490}
.meta{color:#475569;font-size:12px}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:12px 0}
.kpi{background:#f4f7fb;border:1px solid #d8e2ee;border-radius:6px;padding:10px 12px}
.kpi-k{font-size:12px;color:#475569} .kpi-v{font-size:18px;font-weight:700;font-family:ui-monospace,Menlo,monospace}
table{width:100%;border-collapse:collapse;font-size:12.5px} th,td{border:1px solid #d8e2ee;padding:6px 9px;text-align:left} th{background:#f1f5f9}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.note{background:#f0f9ff;border-left:3px solid #0891b2;padding:8px 12px;margin:10px 0;font-size:12.5px;color:#0c4a6e}
@media print{body{background:#fff;margin:10px}.card{break-inside:avoid}}
</style></head><body>`)

	b.WriteString(fmt.Sprintf(`<div class="card"><h1>%s</h1>`, html.EscapeString(rep.Title)))
	b.WriteString(fmt.Sprintf(`<div class="meta">报告编号：<b class="mono">%s</b> · 统计时段：<span class="mono">%s ~ %s</span> · 生成时间：%s · 脱敏：%s</div>`,
		html.EscapeString(rep.ReportCode),
		time.UnixMilli(rep.FromMs).Format("2006-01-02 15:04"),
		time.UnixMilli(rep.ToMs).Format("2006-01-02 15:04"),
		time.UnixMilli(rep.GeneratedAt).Format("2006-01-02 15:04:05"),
		map[bool]string{true: "已开启（默认隐藏敏感地址段）", false: "已关闭（原始完整地址）"}[mask],
	))
	b.WriteString(fmt.Sprintf(`<div class="note">覆盖说明：%s</div>`, esc(fmt.Sprintf("%v", mapGet(sum, "probe_gap_note")))))

	b.WriteString(`<div class="kpis">`)
	kpis := [][2]string{
		{"网络可用率", fmtAnyNum(mapGet(sum, "availability_pct"), "%")},
		{"有效监测覆盖率", fmtAnyNum(mapGet(sum, "monitoring_coverage_pct"), "%")},
		{"平均 / P95 时延", fmt.Sprintf("%s / %s", fmtAnyNum(mapGet(sum, "avg_rtt_ms"), "ms"), fmtAnyNum(mapGet(sum, "p95_rtt_ms"), "ms"))},
		{"平均丢包 / 抖动", fmt.Sprintf("%s / %s", fmtAnyNum(mapGet(sum, "avg_loss_pct"), "%"), fmtAnyNum(mapGet(sum, "avg_jitter_ms"), "ms"))},
		{"累计宽带中断", fmtAnyNum(mapGet(sum, "total_outage_sec"), " 秒")},
		{"最长单次中断", fmtAnyNum(mapGet(sum, "max_outage_sec"), " 秒")},
		{"故障事件数 / 路由变更", fmt.Sprintf("%v 次 / %v 次", mapGet(sum, "incident_count"), mapGet(sum, "route_change_count"))},
		{"P99 时延", fmtAnyNum(mapGet(sum, "p99_rtt_ms"), "ms")},
	}
	for _, k := range kpis {
		b.WriteString(fmt.Sprintf(`<div class="kpi"><div class="kpi-k">%s</div><div class="kpi-v">%s</div></div>`,
			html.EscapeString(k[0]), html.EscapeString(k[1])))
	}
	b.WriteString(`</div></div>`)

	// Gateway Control & External Targets Comparison (Essential for ISP ticket evidence!)
	b.WriteString(`<div class="card"><h2>一、本地网关对照与多外部目标客观数据（报障核心依据）</h2>`)
	b.WriteString(`<p><b>家庭默认网关对照（证明家庭局域网及路由器侧链路状态）：</b>`)
	if has, _ := mapGet(gw, "has_data").(bool); has {
		b.WriteString(fmt.Sprintf(`周期数 <span class="mono">%v</span> · 可用率 <b class="mono">%s</b> · 丢包率 <b class="mono">%s</b> · 平均时延 <b class="mono">%s</b>`,
			mapGet(gw, "cycles"), fmtAnyNum(mapGet(gw, "availability"), "%"), fmtAnyNum(mapGet(gw, "loss_pct"), "%"), fmtAnyNum(mapGet(gw, "avg_rtt_ms"), "ms")))
	} else {
		b.WriteString(`暂无家庭网关探测样本（建议启用默认网关 1 秒级探测以提供最强对照依据）。`)
	}
	b.WriteString(`</p>`)

	extList := asSlice(mapGet(rep.Data, "external_targets"))
	if len(extList) > 0 {
		// Inline SVG horizontal bar chart of external targets avg RTT
		b.WriteString(renderTargetsSVG(extList, mask))
		b.WriteString(`<table><tr><th>目标名称</th><th>地址</th><th>分组</th><th>周期</th><th>可用率</th><th>丢包率</th><th>平均时延</th><th>P95 时延</th></tr>`)
		for _, item := range extList {
			m := asMap(item)
			b.WriteString(fmt.Sprintf(`<tr><td>%s</td><td class="mono">%s</td><td>%s</td><td class="mono">%v</td><td class="mono">%s</td><td class="mono">%s</td><td class="mono">%s</td><td class="mono">%s</td></tr>`,
				esc(fmt.Sprintf("%v", mapGet(m, "name"))),
				esc(fmt.Sprintf("%v", mapGet(m, "address"))),
				esc(fmt.Sprintf("%v", mapGet(m, "group"))),
				mapGet(m, "cycles"),
				fmtAnyNum(mapGet(m, "availability"), "%"),
				fmtAnyNum(mapGet(m, "loss_pct"), "%"),
				fmtAnyNum(mapGet(m, "avg_rtt_ms"), "ms"),
				fmtAnyNum(mapGet(m, "p95_rtt_ms"), "ms"),
			))
		}
		b.WriteString(`</table>`)
	}
	b.WriteString(`</div>`)

	// Evening peak, Speedtest, DNS
	b.WriteString(`<div class="card"><h2>二、晚高峰拥塞、宽带测速与 DNS 质量</h2><table>`)
	b.WriteString(fmt.Sprintf(`<tr><th style="width:180px">晚高峰 (19:00~23:00) vs 日间</th><td class="mono">晚高峰均延 %s / 丢包 %s（%v周期） | 日间均延 %s / 丢包 %s（%v周期）</td></tr>`,
		fmtAnyNum(mapGet(peak, "peak_avg_rtt_ms"), "ms"), fmtAnyNum(mapGet(peak, "peak_loss_pct"), "%"), mapGet(peak, "peak_cycles"),
		fmtAnyNum(mapGet(peak, "day_avg_rtt_ms"), "ms"), fmtAnyNum(mapGet(peak, "day_loss_pct"), "%"), mapGet(peak, "day_cycles")))
	if has, _ := mapGet(spd, "has_data").(bool); has {
		b.WriteString(fmt.Sprintf(`<tr><th>实际宽带速率与达标率</th><td class="mono">下载 %s（达标率 %s） / 上传 %s（达标率 %s） · Bufferbloat 评级: %v（共 %v 次测速）</td></tr>`,
			fmtAnyNum(mapGet(spd, "avg_down_mbps"), " Mbps"), fmtAnyNum(mapGet(spd, "down_compliance_pct"), "%"),
			fmtAnyNum(mapGet(spd, "avg_up_mbps"), " Mbps"), fmtAnyNum(mapGet(spd, "up_compliance_pct"), "%"),
			mapGet(spd, "bufferbloat_grade"), mapGet(spd, "count")))
	} else {
		b.WriteString(`<tr><th>实际宽带速率与达标率</th><td>本周期暂无测速记录（自动测速默认关闭，可按需手动执行）</td></tr>`)
	}
	b.WriteString(fmt.Sprintf(`<tr><th>DNS 解析质量</th><td class="mono">总查询 %v 次 · 成功率 %s · 平均耗时 %s · 失败 %v 次</td></tr>`,
		mapGet(dns, "total"), fmtAnyNum(mapGet(dns, "success_rate"), "%"), fmtAnyNum(mapGet(dns, "avg_ms"), "ms"), mapGet(dns, "failed")))
	b.WriteString(`</table></div>`)

	// Incidents & MTR paths
	incList := asSlice(mapGet(rep.Data, "incident_timeline"))
	b.WriteString(`<div class="card"><h2>三、周期故障时间线与 MTR 路径留证</h2>`)
	if len(incList) > 0 {
		b.WriteString(`<table><tr><th>事件编号</th><th>开始时间</th><th>持续时长</th><th>疑似层级</th><th>事件标题</th><th>置信度</th></tr>`)
		for _, item := range incList {
			m := asMap(item)
			ts := int64(0)
			if v, ok := mapGet(m, "started_at").(float64); ok {
				ts = int64(v)
			} else if v, ok := mapGet(m, "started_at").(int64); ok {
				ts = v
			}
			b.WriteString(fmt.Sprintf(`<tr><td class="mono">%s</td><td class="mono">%s</td><td class="mono">%v 秒</td><td>%s</td><td>%s</td><td class="mono">%v%%</td></tr>`,
				esc(fmt.Sprintf("%v", mapGet(m, "event_code"))),
				time.UnixMilli(ts).Format("2006-01-02 15:04:05"),
				mapGet(m, "duration_sec"),
				esc(fmt.Sprintf("%v", mapGet(m, "likely_layer"))),
				esc(fmt.Sprintf("%v", mapGet(m, "title"))),
				mapGet(m, "confidence"),
			))
		}
		b.WriteString(`</table>`)
	} else {
		b.WriteString(`<p>本统计周期内无故障事件记录。</p>`)
	}

	mtrList := asSlice(mapGet(rep.Data, "mtr_evidence"))
	if len(mtrList) > 0 {
		b.WriteString(`<h3>MTR 路由追踪摘录</h3><table><tr><th>目标</th><th>协议</th><th>跳数</th><th>终点均延</th><th>终点丢包</th><th>ASN 路径</th></tr>`)
		for _, item := range mtrList {
			m := asMap(item)
			b.WriteString(fmt.Sprintf(`<tr><td>%s (<span class="mono">%s</span>)</td><td class="mono">%v/%v</td><td class="mono">%v</td><td class="mono">%s</td><td class="mono">%s</td><td class="mono">%s</td></tr>`,
				esc(fmt.Sprintf("%v", mapGet(m, "target_name"))),
				esc(fmt.Sprintf("%v", mapGet(m, "resolved_ip"))),
				mapGet(m, "protocol"), mapGet(m, "ip_version"),
				mapGet(m, "total_hops"),
				fmtAnyNum(mapGet(m, "dest_avg_ms"), "ms"),
				fmtAnyNum(mapGet(m, "dest_loss_pct"), "%"),
				esc(fmt.Sprintf("%v", mapGet(m, "asn_path"))),
			))
		}
		b.WriteString(`</table>`)
	}
	b.WriteString(`</div>`)

	// Optimization Recommendations
	recs := asSlice(mapGet(rep.Data, "recommendations"))
	b.WriteString(`<div class="card"><h2>四、诊断结论与优化建议</h2><ul>`)
	for _, r := range recs {
		b.WriteString(fmt.Sprintf(`<li>%s</li>`, esc(fmt.Sprintf("%v", r))))
	}
	b.WriteString(`</ul></div></body></html>`)
	return b.String()
}

func renderTargetsSVG(targets []any, mask bool) string {
	maxRTT := 10.0
	type row struct {
		label string
		rtt   float64
		loss  float64
	}
	var rows []row
	for _, item := range targets {
		m := asMap(item)
		var rtt, loss float64
		switch v := mapGet(m, "avg_rtt_ms").(type) {
		case float64:
			rtt = v
		case *float64:
			if v != nil {
				rtt = *v
			}
		}
		if v, ok := mapGet(m, "loss_pct").(float64); ok {
			loss = v
		}
		if rtt > maxRTT {
			maxRTT = rtt
		}
		rows = append(rows, row{
			label: maybeMask(fmt.Sprintf("%v", mapGet(m, "name")), mask),
			rtt:   rtt,
			loss:  loss,
		})
	}
	if len(rows) == 0 {
		return ""
	}
	h := len(rows)*26 + 24
	var b strings.Builder
	b.WriteString(fmt.Sprintf(`<svg viewBox="0 0 680 %d" width="100%%" style="max-width:680px;margin:8px 0 14px;display:block">`, h))
	for i, r := range rows {
		y := i*26 + 10
		barW := int((r.rtt / maxRTT) * 340)
		if barW < 4 && r.rtt > 0 {
			barW = 4
		}
		fill := "#0891b2"
		if r.loss >= 2 {
			fill = "#e11d48"
		} else if r.loss > 0 {
			fill = "#d97706"
		}
		b.WriteString(fmt.Sprintf(`<text x="4" y="%d" font-size="11.5" fill="#334155">%s</text>`, y+12, html.EscapeString(r.label)))
		b.WriteString(fmt.Sprintf(`<rect x="190" y="%d" width="%d" height="14" rx="3" fill="%s"/>`, y+1, barW, fill))
		b.WriteString(fmt.Sprintf(`<text x="%d" y="%d" font-size="11" font-family="monospace" fill="#0f172a">%.1fms (丢包 %.1f%%)</text>`, 198+barW, y+12, r.rtt, r.loss))
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// RenderCSV outputs a UTF-8 BOM formula-safe CSV of report summary & external targets.
func RenderCSV(rep model.QualityReport, mask bool) string {
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(&buf)

	sum := asMap(mapGet(rep.Data, "summary"))
	_ = w.Write([]string{"报告编号", "报告类型", "标题", "开始时间", "结束时间"})
	_ = w.Write([]string{
		safeCSVCell(rep.ReportCode),
		safeCSVCell(rep.ReportType),
		safeCSVCell(rep.Title),
		time.UnixMilli(rep.FromMs).Format("2006-01-02 15:04:05"),
		time.UnixMilli(rep.ToMs).Format("2006-01-02 15:04:05"),
	})
	_ = w.Write([]string{})
	_ = w.Write([]string{"核心指标", "数值"})
	_ = w.Write([]string{"网络可用率", fmtAnyNum(mapGet(sum, "availability_pct"), "%")})
	_ = w.Write([]string{"有效监测覆盖率", fmtAnyNum(mapGet(sum, "monitoring_coverage_pct"), "%")})
	_ = w.Write([]string{"平均时延", fmtAnyNum(mapGet(sum, "avg_rtt_ms"), " ms")})
	_ = w.Write([]string{"P95时延", fmtAnyNum(mapGet(sum, "p95_rtt_ms"), " ms")})
	_ = w.Write([]string{"P99时延", fmtAnyNum(mapGet(sum, "p99_rtt_ms"), " ms")})
	_ = w.Write([]string{"平均丢包率", fmtAnyNum(mapGet(sum, "avg_loss_pct"), "%")})
	_ = w.Write([]string{"平均抖动", fmtAnyNum(mapGet(sum, "avg_jitter_ms"), " ms")})
	_ = w.Write([]string{"累计中断时长(秒)", fmt.Sprintf("%v", mapGet(sum, "total_outage_sec"))})
	_ = w.Write([]string{"故障次数", fmt.Sprintf("%v", mapGet(sum, "incident_count"))})
	_ = w.Write([]string{})
	_ = w.Write([]string{"目标名称", "地址", "分组", "探测周期", "可用率", "丢包率", "平均时延", "P95时延"})
	for _, item := range asSlice(mapGet(rep.Data, "external_targets")) {
		m := asMap(item)
		_ = w.Write([]string{
			safeCSVCell(maybeMask(fmt.Sprintf("%v", mapGet(m, "name")), mask)),
			safeCSVCell(maybeMask(fmt.Sprintf("%v", mapGet(m, "address")), mask)),
			safeCSVCell(fmt.Sprintf("%v", mapGet(m, "group"))),
			fmt.Sprintf("%v", mapGet(m, "cycles")),
			fmtAnyNum(mapGet(m, "availability"), "%"),
			fmtAnyNum(mapGet(m, "loss_pct"), "%"),
			fmtAnyNum(mapGet(m, "avg_rtt_ms"), "ms"),
			fmtAnyNum(mapGet(m, "p95_rtt_ms"), "ms"),
		})
	}
	w.Flush()
	return buf.String()
}

// RenderPDF builds a compact, valid single-page PDF 1.4 summary binary (zero external binaries needed).
func RenderPDF(rep model.QualityReport, mask bool) []byte {
	sum := asMap(mapGet(rep.Data, "summary"))
	gw := asMap(mapGet(rep.Data, "gateway_control"))
	spd := asMap(mapGet(rep.Data, "speedtest_summary"))

	lines := []string{
		"HomeNet Monitor - Network Quality & ISP Ticket Report",
		fmt.Sprintf("Report Code: %s   Type: %s", rep.ReportCode, rep.ReportType),
		fmt.Sprintf("Window: %s to %s", time.UnixMilli(rep.FromMs).Format("2006-01-02 15:04"), time.UnixMilli(rep.ToMs).Format("2006-01-02 15:04")),
		fmt.Sprintf("Generated: %s   Masking: %v", time.UnixMilli(rep.GeneratedAt).Format("2006-01-02 15:04:05"), mask),
		"------------------------------------------------------------------------",
		fmt.Sprintf("Availability: %s   Monitoring Coverage: %s", fmtAnyNum(mapGet(sum, "availability_pct"), "%"), fmtAnyNum(mapGet(sum, "monitoring_coverage_pct"), "%")),
		fmt.Sprintf("Latency Avg / P95 / P99: %s / %s / %s", fmtAnyNum(mapGet(sum, "avg_rtt_ms"), "ms"), fmtAnyNum(mapGet(sum, "p95_rtt_ms"), "ms"), fmtAnyNum(mapGet(sum, "p99_rtt_ms"), "ms")),
		fmt.Sprintf("Packet Loss: %s   Jitter: %s   Route Changes: %v", fmtAnyNum(mapGet(sum, "avg_loss_pct"), "%"), fmtAnyNum(mapGet(sum, "avg_jitter_ms"), "ms"), mapGet(sum, "route_change_count")),
		fmt.Sprintf("Incidents: %v   Total Outage: %vs   Max Outage: %vs", mapGet(sum, "incident_count"), mapGet(sum, "total_outage_sec"), mapGet(sum, "max_outage_sec")),
		fmt.Sprintf("Gateway Control: avail=%s loss=%s avg=%s", fmtAnyNum(mapGet(gw, "availability"), "%"), fmtAnyNum(mapGet(gw, "loss_pct"), "%"), fmtAnyNum(mapGet(gw, "avg_rtt_ms"), "ms")),
		fmt.Sprintf("Speedtest Summary: count=%v down=%s up=%s grade=%v", mapGet(spd, "count"), fmtAnyNum(mapGet(spd, "avg_down_mbps"), "Mbps"), fmtAnyNum(mapGet(spd, "avg_up_mbps"), "Mbps"), mapGet(spd, "bufferbloat_grade")),
		"------------------------------------------------------------------------",
		"External Core Targets:",
	}
	for i, item := range asSlice(mapGet(rep.Data, "external_targets")) {
		if i >= 12 {
			break
		}
		m := asMap(item)
		addr := maybeMask(fmt.Sprintf("%v", mapGet(m, "address")), mask)
		lines = append(lines, fmt.Sprintf("  - %s | avail=%s | loss=%s | avg=%s | p95=%s",
			asciiOnly(addr), fmtAnyNum(mapGet(m, "availability"), "%"), fmtAnyNum(mapGet(m, "loss_pct"), "%"),
			fmtAnyNum(mapGet(m, "avg_rtt_ms"), "ms"), fmtAnyNum(mapGet(m, "p95_rtt_ms"), "ms")))
	}
	lines = append(lines, "Note: For full Chinese charts & MTR tables, export the HTML report.")

	var stream bytes.Buffer
	stream.WriteString("BT\n/F1 10 Tf\n40 770 Td\n15 TL\n")
	for _, ln := range lines {
		clean := pdfEscape(asciiOnly(ln))
		stream.WriteString(fmt.Sprintf("(%s) Tj T*\n", clean))
	}
	stream.WriteString("ET\n")

	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.4\n")
	offsets := make([]int, 0, 6)
	addObj := func(body string) {
		offsets = append(offsets, pdf.Len())
		pdf.WriteString(fmt.Sprintf("%d 0 obj\n%s\nendobj\n", len(offsets), body))
	}
	addObj("<< /Type /Catalog /Pages 2 0 R >>")
	addObj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	addObj("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 812] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>")
	addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	addObj(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", stream.Len(), stream.String()))

	xrefPos := pdf.Len()
	pdf.WriteString(fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1))
	for _, off := range offsets {
		pdf.WriteString(fmt.Sprintf("%010d 00000 n \n", off))
	}
	pdf.WriteString(fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xrefPos))
	return pdf.Bytes()
}

func asciiOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r <= 126 {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "(", `\(`)
	s = strings.ReplaceAll(s, ")", `\)`)
	return s
}
