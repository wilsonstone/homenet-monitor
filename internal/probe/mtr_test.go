package probe

import (
	"testing"

	"homenet-monitor/internal/model"
)

func TestAnalyzeTraceIntermediateRateLimitingNotFalseLoss(t *testing.T) {
	f1, f5, f12, f15 := 1.0, 5.0, 12.0, 15.0
	tr := &model.RouteTrace{
		ResolvedIP: "223.5.5.5",
		DestAvgMs:  &f15,
		Hops: []model.TraceHop{
			{Hop: 1, IP: "192.168.50.1", ASN: "PRIVATE", Sent: 5, Received: 5, LossRate: 0, AvgMs: &f1},
			// Intermediate router drops 80% of ICMP TTL-exceeded (control-plane rate limiting)
			{Hop: 2, IP: "100.64.0.1", ASN: "CGNAT", Sent: 5, Received: 1, LossRate: 80, AvgMs: &f5},
			// Subsequent hops forward cleanly with 0% loss
			{Hop: 3, IP: "202.97.10.1", ASN: "AS4134", Sent: 5, Received: 5, LossRate: 0, AvgMs: &f12},
			{Hop: 4, IP: "223.5.5.5", ASN: "AS37963", Sent: 5, Received: 5, LossRate: 0, AvgMs: &f15},
		},
	}
	ana := AnalyzeTrace(tr, nil)
	if !tr.Hops[1].RateLimitedSuspect {
		t.Fatal("expected hop 2 with 80% loss followed by 0% loss hops to be marked RateLimitedSuspect=true")
	}
	if tr.Hops[3].RateLimitedSuspect {
		t.Fatal("destination hop with 0% loss must not be marked RateLimitedSuspect")
	}
	if len(ana.CounterEvidence) == 0 {
		t.Fatal("expected counter evidence explaining intermediate ICMP rate limiting")
	}
}

func TestAnalyzeTracePathDiffAndDetourAndCrossISP(t *testing.T) {
	f10, f20, f85, f90 := 10.0, 20.0, 85.0, 90.0
	prev := &model.RouteTrace{
		ResolvedIP:    "119.29.29.29",
		DestAvgMs:     &f20,
		PathSignature: "192.168.50.1>202.97.1.1>119.29.29.29",
		Hops: []model.TraceHop{
			{Hop: 1, IP: "192.168.50.1", ASN: "PRIVATE", Sent: 5, Received: 5, AvgMs: &f10},
			{Hop: 2, IP: "202.97.1.1", ASN: "AS4134", Sent: 5, Received: 5, AvgMs: &f20},
			{Hop: 3, IP: "119.29.29.29", ASN: "AS45090", Sent: 5, Received: 5, AvgMs: &f20},
		},
		Analysis: model.TraceAnalysis{ASNPath: []string{"AS4134", "AS45090"}},
	}

	cur := &model.RouteTrace{
		ResolvedIP:    "119.29.29.29",
		DestAvgMs:     &f90,
		PathSignature: "192.168.50.1>202.97.1.1>219.158.1.1>221.176.1.1>129.250.1.1>119.29.29.29",
		Hops: []model.TraceHop{
			{Hop: 1, IP: "192.168.50.1", ASN: "PRIVATE", Sent: 5, Received: 5, AvgMs: &f10},
			{Hop: 2, IP: "202.97.1.1", ASN: "AS4134", Sent: 5, Received: 5, AvgMs: &f20},
			{Hop: 3, IP: "219.158.1.1", ASN: "AS4837", Sent: 5, Received: 5, AvgMs: &f85},
			{Hop: 4, IP: "221.176.1.1", ASN: "AS9808", Sent: 5, Received: 5, AvgMs: &f85},
			{Hop: 5, IP: "129.250.1.1", ASN: "AS2914", Sent: 5, Received: 5, AvgMs: &f90},
			{Hop: 6, IP: "119.29.29.29", ASN: "AS45090", Sent: 5, Received: 5, AvgMs: &f90},
		},
	}

	ana := AnalyzeTrace(cur, prev)
	if !ana.PathChanged || !ana.ASNPathChanged {
		t.Fatalf("expected PathChanged & ASNPathChanged, got %+v", ana)
	}
	if !ana.CrossISPSuspected {
		t.Fatalf("expected CrossISPSuspected across Telecom/Unicom/Mobile, got %+v", ana)
	}
	if ana.LatencyJumpHop != 3 {
		t.Fatalf("expected LatencyJumpHop=3 (+65ms), got %+v", ana)
	}
}

func TestLookupOfflineASN(t *testing.T) {
	if got := LookupOfflineASN("192.168.50.1"); got.ASN != "PRIVATE" {
		t.Fatalf("expected PRIVATE, got %+v", got)
	}
	if got := LookupOfflineASN("223.5.5.5"); got.ASN != "AS37963" {
		t.Fatalf("expected AS37963, got %+v", got)
	}
	if got := LookupOfflineASN("198.51.100.1"); got.ASN != "未知" {
		t.Fatalf("expected 未知 for unmatched documentation IP, got %+v", got)
	}
}
