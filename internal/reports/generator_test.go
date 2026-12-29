package reports

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store/sqlite"
)

func TestGeneratePeriodicAndISPTicketReports(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "rep.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	gw := &model.Target{Name: "家庭网关", GroupName: "家庭路由器", ProbeType: "icmp", Address: "192.168.50.1", IPVersion: "ipv4", IntervalSec: 10, TimeoutMs: 1000, PacketCount: 5, PacketIntervalMs: 200, Enabled: true}
	ext := &model.Target{Name: "阿里DNS", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "223.5.5.5", IPVersion: "ipv4", IntervalSec: 10, TimeoutMs: 1000, PacketCount: 5, PacketIntervalMs: 200, IsCore: true, Enabled: true}
	_ = st.CreateTarget(ctx, gw)
	_ = st.CreateTarget(ctx, ext)

	now := time.Now().UnixMilli()
	gwRtt, extRtt := 1.2, 18.5
	_ = st.WriteICMPBatch(ctx, []model.ICMPMetric{
		{TargetID: gw.ID, TS: now - 60_000, IPVersion: "ipv4", Sent: 5, Received: 5, LossRate: 0, AvgRTT: &gwRtt, RTTSamples: []float64{1.1, 1.2, 1.3, 1.2, 1.2}},
		{TargetID: ext.ID, TS: now - 60_000, IPVersion: "ipv4", Sent: 5, Received: 4, LossRate: 20, AvgRTT: &extRtt, RTTSamples: []float64{17.0, 18.0, 19.0, 20.0}},
	})
	// Seed a probe_self anomaly -> must NOT be counted in report network incident_count
	_ = st.CreateIncident(ctx, &model.Incident{
		EventCode:   "INC-SELF-EXCL",
		Status:      "resolved",
		Severity:    "warning",
		FaultType:   "probe_self",
		LikelyLayer: "L1 Linux 探针自身",
		Title:       "探针自身资源异常",
		StartedAt:   now - 30_000,
		DurationSec: 12,
	})

	gen := NewGenerator(st)
	rep, err := gen.Generate(ctx, "isp_ticket", now-3600_000, now, true)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if sumMap, ok := rep.Data["summary"].(map[string]any); ok {
		if cnt, _ := sumMap["incident_count"].(int); cnt != 0 {
			t.Fatalf("expected probe_self excluded from report incident_count, got %d", cnt)
		}
	}
	if rep.ID <= 0 || !strings.HasPrefix(rep.ReportCode, "RPT-ISP-") {
		t.Fatalf("unexpected report metadata: %+v", rep)
	}

	htmlOut := RenderHTML(rep, true)
	if !strings.Contains(htmlOut, "家庭默认网关对照") || !strings.Contains(htmlOut, "223.5.*.*") || !strings.Contains(htmlOut, "<svg") {
		t.Fatalf("expected masked ISP ticket HTML with gateway control and SVG chart")
	}

	pdfOut := RenderPDF(rep, true)
	if !bytes.HasPrefix(pdfOut, []byte("%PDF-1.4")) {
		t.Fatalf("expected valid PDF header")
	}

	csvOut := RenderCSV(rep, true)
	if !strings.Contains(csvOut, "网络可用率") || !strings.Contains(csvOut, "223.5.*.*") {
		t.Fatalf("expected masked CSV output")
	}
}
