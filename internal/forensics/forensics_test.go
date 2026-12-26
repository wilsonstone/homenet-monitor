package forensics

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"homenet-monitor/internal/model"
)

func TestPrivacyMaskingAndExports(t *testing.T) {
	masked := MaskSensitive("gateway 192.168.50.1 public 223.5.5.5 mac 14:c8:8b:e5:0a:1b")
	if strings.Contains(masked, "50.1") || strings.Contains(masked, "5.5") || strings.Contains(masked, "e5:0a:1b") {
		t.Fatalf("sensitive values were not masked: %s", masked)
	}

	avg := 15.2
	inc := model.Incident{
		ID: 1, EventCode: "INC-20261226-0001", Status: "open", Severity: "critical",
		FaultType: "wan_or_isp", LikelyLayer: "L3", Confidence: 84,
		Title: "疑似 WAN 异常", Summary: "测试摘要 192.168.50.1",
		Evidence: []string{"证据 223.5.5.5"}, CounterEvidence: []string{"反向证据"},
		TroubleshootingSteps: []string{"检查光猫"}, StartedAt: time.Now().UnixMilli(),
	}
	f := &model.IncidentForensics{
		IncidentID: 1, EventCode: inc.EventCode, CapturedAt: time.Now().UnixMilli(),
		GatewayStatus: map[string]any{"gateway_ip": "192.168.50.1", "reachable": true},
		IPv4OK:        true, IPv6OK: false,
		MTRTraces: []model.RouteTrace{{
			TargetName: "阿里DNS", ResolvedIP: "223.5.5.5", Protocol: "icmp", IPVersion: "ipv4", TotalHops: 1, Reached: true,
			Hops: []model.TraceHop{{Hop: 1, IP: "192.168.50.1", ASN: "PRIVATE", Sent: 3, Received: 3, AvgMs: &avg}},
		}},
	}

	htmlOut := RenderHTML(inc, f, true)
	if !strings.Contains(htmlOut, "INC-20261226-0001") || strings.Contains(htmlOut, "192.168.50.1") {
		t.Fatalf("HTML export failed masking or content check")
	}

	csvOut := RenderCSV(inc, f, true)
	if !strings.Contains(string(csvOut), "mtr_hop") || strings.Contains(string(csvOut), "192.168.50.1") {
		t.Fatalf("CSV export failed masking or content check")
	}

	pdfOut := RenderPDF(inc, f, true)
	if !bytes.HasPrefix(pdfOut, []byte("%PDF-1.4")) || !bytes.Contains(pdfOut, []byte("%%EOF")) {
		t.Fatalf("PDF export missing valid PDF header/footer")
	}
}
