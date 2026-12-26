package forensics

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"

	"homenet-monitor/internal/model"
)

var (
	ipv4Re = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
	macRe  = regexp.MustCompile(`(?i)\b([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}):[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}\b`)
)

// MaskSensitive redacts IPv4 last two octets and MAC last three octets by default for safe sharing.
func MaskSensitive(s string) string {
	s = ipv4Re.ReplaceAllString(s, "$1.$2.*.*")
	s = macRe.ReplaceAllString(s, "$1:**:**:**")
	return s
}

func maybeMask(s string, mask bool) string {
	if !mask {
		return s
	}
	return MaskSensitive(s)
}

// RenderHTML generates a clean, self-contained, printable Chinese HTML forensic report.
func RenderHTML(inc model.Incident, f *model.IncidentForensics, mask bool) string {
	var b strings.Builder
	esc := func(s string) string { return html.EscapeString(maybeMask(s, mask)) }

	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>故障现场取证报告 `)
	b.WriteString(html.EscapeString(inc.EventCode))
	b.WriteString(`</title><style>
body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;background:#f8fafc;color:#0f172a;margin:24px;font-size:13px;line-height:1.6}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:16px 20px;margin-bottom:14px}
h1{font-size:20px;margin:0 0 6px} h2{font-size:15px;margin:0 0 10px;border-bottom:1px solid #e2e8f0;padding-bottom:6px}
table{width:100%;border-collapse:collapse;font-size:12px} th,td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left} th{background:#f1f5f9}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace} .badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;background:#e2e8f0}
.mask-note{color:#475569;font-size:12px}
</style></head><body>`)

	b.WriteString(`<div class="card"><h1>HomeNet Monitor 故障现场取证报告</h1>`)
	b.WriteString(fmt.Sprintf(`<div class="mask-note">事件编号：<b class="mono">%s</b> · 生成时间：%s · 脱敏模式：<b>%s</b></div>`,
		html.EscapeString(inc.EventCode), time.Now().Format("2006-01-02 15:04:05"),
		map[bool]string{true: "已开启（默认隐藏公网/内网敏感地址段与 MAC）", false: "已关闭（原始完整地址）"}[mask]))
	b.WriteString(`</div>`)

	resolvedStr := "进行中"
	if inc.ResolvedAt != nil {
		resolvedStr = time.UnixMilli(*inc.ResolvedAt).Format("2006-01-02 15:04:05")
	}

	b.WriteString(`<div class="card"><h2>一、诊断结论（推测依据）</h2><table>`)
	rows := [][2]string{
		{"事件标题", inc.Title},
		{"疑似故障层级", inc.LikelyLayer},
		{"故障类型 / 级别", fmt.Sprintf("%s / %s", inc.FaultType, inc.Severity)},
		{"影响范围", inc.Scope},
		{"置信度", fmt.Sprintf("%d%%（规则引擎推测，非已确认根因）", inc.Confidence)},
		{"开始 / 恢复 / 持续", fmt.Sprintf("%s / %s / %d 秒", time.UnixMilli(inc.StartedAt).Format("2006-01-02 15:04:05"), resolvedStr, inc.DurationSec)},
		{"诊断摘要", inc.Summary},
	}
	for _, r := range rows {
		b.WriteString(fmt.Sprintf(`<tr><th style="width:160px">%s</th><td>%s</td></tr>`, html.EscapeString(r[0]), esc(r[1])))
	}
	b.WriteString(`</table>`)

	writeList := func(title string, items []string) {
		b.WriteString(fmt.Sprintf(`<h3>%s</h3><ul>`, title))
		if len(items) == 0 {
			b.WriteString(`<li>无</li>`)
		}
		for _, it := range items {
			b.WriteString(fmt.Sprintf(`<li>%s</li>`, esc(it)))
		}
		b.WriteString(`</ul>`)
	}
	writeList("判断依据", inc.Evidence)
	writeList("反向证据", inc.CounterEvidence)
	writeList("建议排查步骤", inc.TroubleshootingSteps)
	b.WriteString(`</div>`)

	if f != nil {
		b.WriteString(`<div class="card"><h2>二、故障现场快照（网关 / 探针负载 / 双栈连通性）</h2><table>`)
		b.WriteString(fmt.Sprintf(`<tr><th style="width:180px">默认网关状态</th><td class="mono">%s</td></tr>`, esc(fmt.Sprintf("%v", f.GatewayStatus))))
		b.WriteString(fmt.Sprintf(`<tr><th>IPv4 / IPv6 连通性</th><td class="mono">IPv4=%v | IPv6=%v</td></tr>`, f.IPv4OK, f.IPv6OK))
		b.WriteString(fmt.Sprintf(`<tr><th>探针系统负载</th><td class="mono">%s</td></tr>`, esc(fmt.Sprintf("%v", f.SystemSnapshot))))
		b.WriteString(fmt.Sprintf(`<tr><th>采集监测样本数</th><td class="mono">故障前15分: %d 条 | 故障期间: %d 条 | 恢复后15分: %d 条</td></tr>`,
			len(f.PreMetrics), len(f.DuringMetrics), len(f.PostMetrics)))
		b.WriteString(`</table></div>`)

		if len(f.MTRTraces) > 0 {
			b.WriteString(`<div class="card"><h2>三、现场 MTR 路由追踪记录</h2>`)
			for _, tr := range f.MTRTraces {
				b.WriteString(fmt.Sprintf(`<p>目标：<b>%s</b> (<span class="mono">%s</span>) · 协议：%s/%s · 总跳数：%d · 可达：%v</p>`,
					esc(tr.TargetName), esc(tr.ResolvedIP), tr.Protocol, tr.IPVersion, tr.TotalHops, tr.Reached))
				b.WriteString(`<table><tr><th>跳</th><th>IP</th><th>ASN / 运营商</th><th>丢包%</th><th>最小/均/最大(ms)</th><th>备注</th></tr>`)
				for _, h := range tr.Hops {
					ipStr := "*"
					if h.IP != "" {
						ipStr = esc(h.IP)
					}
					rttStr := "-"
					if h.AvgMs != nil {
						rttStr = fmt.Sprintf("%.1f / %.1f / %.1f", valOr0(h.MinMs), *h.AvgMs, valOr0(h.MaxMs))
					}
					note := ""
					if h.RateLimitedSuspect {
						note = "疑似中间节点ICMP限速（非转发丢包）"
					}
					b.WriteString(fmt.Sprintf(`<tr><td class="mono">%d</td><td class="mono">%s</td><td>%s %s</td><td class="mono">%.1f%%</td><td class="mono">%s</td><td>%s</td></tr>`,
						h.Hop, ipStr, html.EscapeString(h.ASN), html.EscapeString(h.ISP), h.LossRate, rttStr, html.EscapeString(note)))
				}
				b.WriteString(`</table>`)
			}
			b.WriteString(`</div>`)
		}
	}

	b.WriteString(`</body></html>`)
	return b.String()
}

// RenderCSV exports raw pre/during/post ICMP samples and MTR hops as UTF-8 BOM CSV.
func RenderCSV(inc model.Incident, f *model.IncidentForensics, mask bool) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	cw := csv.NewWriter(&buf)

	clean := func(s string) string {
		s = maybeMask(s, mask)
		if s != "" && strings.ContainsAny(s[:1], "=+-@\t\r") {
			return "'" + s
		}
		return s
	}

	_ = cw.Write([]string{"section", "event_code", "timestamp", "target_or_hop", "ip", "sent", "received", "loss_pct", "avg_ms", "jitter_ms", "note"})
	if f != nil {
		writeICMP := func(sec string, rows []model.ICMPMetric) {
			for _, m := range rows {
				_ = cw.Write([]string{
					sec, inc.EventCode, time.UnixMilli(m.TS).Format(time.RFC3339),
					strconv.FormatInt(m.TargetID, 10), clean(m.ResolvedIP),
					strconv.Itoa(m.Sent), strconv.Itoa(m.Received),
					fmt.Sprintf("%.2f", m.LossRate), fmtFloatPtr(m.AvgRTT), fmtFloatPtr(m.Jitter), clean(m.ErrorMsg),
				})
			}
		}
		writeICMP("pre_15m", f.PreMetrics)
		writeICMP("during", f.DuringMetrics)
		writeICMP("post_15m", f.PostMetrics)

		for _, tr := range f.MTRTraces {
			for _, h := range tr.Hops {
				note := h.ASN + " " + h.ISP
				if h.RateLimitedSuspect {
					note += " [ICMP_RATE_LIMITED_SUSPECTED]"
				}
				_ = cw.Write([]string{
					"mtr_hop", inc.EventCode, time.UnixMilli(tr.TS).Format(time.RFC3339),
					fmt.Sprintf("hop_%d", h.Hop), clean(h.IP),
					strconv.Itoa(h.Sent), strconv.Itoa(h.Received),
					fmt.Sprintf("%.2f", h.LossRate), fmtFloatPtr(h.AvgMs), fmtFloatPtr(h.JitterMs), clean(note),
				})
			}
		}
	}
	cw.Flush()
	return buf.Bytes()
}

// RenderPDF builds a standards-compliant, zero-dependency PDF 1.4 incident forensic report.
func RenderPDF(inc model.Incident, f *model.IncidentForensics, mask bool) []byte {
	lines := []string{
		"HomeNet Monitor - Incident Forensic Report",
		fmt.Sprintf("Event Code: %s | Severity: %s | Confidence: %d%%", inc.EventCode, inc.Severity, inc.Confidence),
		fmt.Sprintf("Fault Type: %s | Status: %s | Duration: %ds", inc.FaultType, inc.Status, inc.DurationSec),
		fmt.Sprintf("Started At: %s", time.UnixMilli(inc.StartedAt).Format("2006-01-02 15:04:05")),
		fmt.Sprintf("Privacy Masking: %v", mask),
		"------------------------------------------------------------------------",
	}
	if f != nil {
		lines = append(lines,
			fmt.Sprintf("Dual-Stack Check: IPv4=%v | IPv6=%v", f.IPv4OK, f.IPv6OK),
			fmt.Sprintf("Gateway Snapshot: %s", asciiSafe(maybeMask(fmt.Sprintf("%v", f.GatewayStatus), mask))),
			fmt.Sprintf("System Snapshot:  %s", asciiSafe(fmt.Sprintf("%v", f.SystemSnapshot))),
			fmt.Sprintf("Metrics Captured: pre_15m=%d | during=%d | post_15m=%d", len(f.PreMetrics), len(f.DuringMetrics), len(f.PostMetrics)),
			"------------------------------------------------------------------------",
		)
		for _, tr := range f.MTRTraces {
			lines = append(lines, fmt.Sprintf("MTR Trace -> %s (%s/%s) hops=%d reached=%v",
				asciiSafe(maybeMask(tr.ResolvedIP, mask)), tr.Protocol, tr.IPVersion, tr.TotalHops, tr.Reached))
			for _, h := range tr.Hops {
				ipStr := "*"
				if h.IP != "" {
					ipStr = maybeMask(h.IP, mask)
				}
				flag := ""
				if h.RateLimitedSuspect {
					flag = " [ICMP-RateLimit]"
				}
				lines = append(lines, fmt.Sprintf("  Hop %2d | %-18s | %-8s | loss %5.1f%% | avg %6s ms%s",
					h.Hop, asciiSafe(ipStr), asciiSafe(h.ASN), h.LossRate, fmtFloatPtr(h.AvgMs), flag))
				if len(lines) >= 48 {
					break
				}
			}
		}
	}
	lines = append(lines, "------------------------------------------------------------------------",
		"Note: Full Chinese details are available in the HTML & CSV exports.")

	return buildMinimalPDF(lines)
}

func buildMinimalPDF(lines []string) []byte {
	var stream bytes.Buffer
	stream.WriteString("BT\n/F1 10 Tf\n40 760 Td\n14 TL\n")
	for _, l := range lines {
		esc := strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`).Replace(asciiSafe(l))
		if len(esc) > 95 {
			esc = esc[:95]
		}
		stream.WriteString("(" + esc + ") Tj T*\n")
	}
	stream.WriteString("ET\n")

	objs := []string{
		"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
		"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
		"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
		"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
		fmt.Sprintf("5 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", stream.Len(), stream.String()),
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs)+1)
	for i, o := range objs {
		offsets[i+1] = out.Len()
		out.WriteString(o)
	}
	xrefPos := out.Len()
	out.WriteString(fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(objs)+1))
	for i := 1; i <= len(objs); i++ {
		out.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}
	out.WriteString(fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xrefPos))
	return out.Bytes()
}

func asciiSafe(s string) string {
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

func valOr0(f *float64) float64 {
	if f == nil {
		return 0
	}
	return *f
}

func fmtFloatPtr(f *float64) string {
	if f == nil {
		return "-"
	}
	return fmt.Sprintf("%.2f", *f)
}
