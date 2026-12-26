package events

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store/sqlite"
)

func TestSingleTargetFailureDoesNotBlameHomeBroadband(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "inc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	gw := model.Target{Name: "网关", GroupName: "家庭路由器", ProbeType: "icmp", Address: "192.168.1.1", Enabled: true}
	t1 := model.Target{Name: "阿里DNS", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "223.5.5.5", Enabled: true}
	t2 := model.Target{Name: "某站点", GroupName: "国内互联网", ProbeType: "icmp", Address: "example.com", Enabled: true}
	_ = st.CreateTarget(ctx, &gw)
	_ = st.CreateTarget(ctx, &t1)
	_ = st.CreateTarget(ctx, &t2)

	eng := NewEngine(st, nil)
	eng.SyncTargets([]model.Target{gw, t1, t2})

	now := time.Now().UnixMilli()
	okRTT := 12.0
	eng.ObserveICMP(ctx, gw, model.ICMPMetric{TargetID: gw.ID, TS: now, Sent: 5, Received: 5, AvgRTT: &okRTT})
	eng.ObserveICMP(ctx, t1, model.ICMPMetric{TargetID: t1.ID, TS: now, Sent: 5, Received: 5, AvgRTT: &okRTT})

	// Single site t2 fails 3 consecutive cycles
	for i := 0; i < 3; i++ {
		eng.ObserveICMP(ctx, t2, model.ICMPMetric{TargetID: t2.ID, TS: now + int64(i*10000), Sent: 5, Received: 0, LossRate: 100})
	}

	open, err := st.ListOpenIncidents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 {
		t.Fatalf("expected 1 open incident, got %d", len(open))
	}
	if open[0].FaultType != "target_specific" {
		t.Fatalf("single site outage must be target_specific, NOT broadband outage; got %s", open[0].FaultType)
	}

	// Now both t1 and t2 fail while gateway stays healthy -> should open wan_or_isp
	for i := 0; i < 3; i++ {
		eng.ObserveICMP(ctx, t1, model.ICMPMetric{TargetID: t1.ID, TS: now + 50000 + int64(i*10000), Sent: 5, Received: 0, LossRate: 100})
	}
	open2, _ := st.ListOpenIncidents(ctx)
	foundWAN := false
	for _, inc := range open2 {
		if inc.FaultType == "wan_or_isp" {
			foundWAN = true
		}
	}
	if !foundWAN {
		t.Fatalf("expected wan_or_isp incident when gateway is healthy and >=2 external targets fail, got %+v", open2)
	}
}

func TestIncidentEventCodeNoCollisionAcrossRestartAndDisableAutoResolve(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "restart_inc.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	t1 := model.Target{Name: "站点A", GroupName: "国内互联网", ProbeType: "icmp", Address: "a.example.com", Enabled: true}
	t2 := model.Target{Name: "站点B", GroupName: "国内互联网", ProbeType: "icmp", Address: "b.example.com", Enabled: true}
	_ = st.CreateTarget(ctx, &t1)
	_ = st.CreateTarget(ctx, &t2)

	eng1 := NewEngine(st, nil)
	eng1.SyncTargets([]model.Target{t1, t2})
	now := time.Now().UnixMilli()
	for i := 0; i < 3; i++ {
		eng1.ObserveICMP(ctx, t1, model.ICMPMetric{TargetID: t1.ID, TS: now + int64(i*1000), Sent: 5, Received: 0, LossRate: 100})
	}

	// Disabling t1 should auto-resolve its stale target_specific incident
	t1.Enabled = false
	eng1.SyncTargets([]model.Target{t1, t2})
	openAfterDisable, _ := st.ListOpenIncidents(ctx)
	if len(openAfterDisable) != 0 {
		t.Fatalf("expected stale incident auto-resolved after disabling target, got %+v", openAfterDisable)
	}

	// Simulate process restart on the SAME day -> new engine must not collide with INC-YYYYMMDD-0001
	eng2 := NewEngine(st, nil)
	eng2.SyncTargets([]model.Target{t1, t2})
	for i := 0; i < 3; i++ {
		eng2.ObserveICMP(ctx, t2, model.ICMPMetric{TargetID: t2.ID, TS: now + 10000 + int64(i*1000), Sent: 5, Received: 0, LossRate: 100})
	}
	allInc, _ := st.ListIncidents(ctx, "all", 0, 0, 20)
	if len(allInc) != 2 {
		t.Fatalf("expected 2 distinct incidents without event_code UNIQUE collision, got %d: %+v", len(allInc), allInc)
	}
	if allInc[0].EventCode == allInc[1].EventCode {
		t.Fatalf("duplicate event_code generated across restart: %s", allInc[0].EventCode)
	}
}

type fakeUnhealthySys struct{}

func (fakeUnhealthySys) Latest() model.SysMetric {
	return model.SysMetric{CPUPct: 92.5, ScheduleLagMs: 650}
}

func TestPhase2RulesInternationalIPv6RouteAndProbeSelfConfidence(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "p2_rules.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	dom1 := model.Target{Name: "阿里DNS", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "223.5.5.5", IPVersion: "ipv4", Enabled: true}
	dom2 := model.Target{Name: "腾讯DNS", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "119.29.29.29", IPVersion: "ipv4", Enabled: true}
	intl1 := model.Target{Name: "Cloudflare", GroupName: "国际公共DNS", ProbeType: "icmp", Address: "1.1.1.1", IPVersion: "ipv4", Enabled: true}
	intl2 := model.Target{Name: "Google", GroupName: "国际公共DNS", ProbeType: "icmp", Address: "8.8.8.8", IPVersion: "ipv4", Enabled: true}
	v6 := model.Target{Name: "阿里IPv6", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "2400:3200::1", IPVersion: "ipv6", Enabled: true}
	for _, ptr := range []*model.Target{&dom1, &dom2, &intl1, &intl2, &v6} {
		_ = st.CreateTarget(ctx, ptr)
	}

	eng := NewEngine(st, nil)
	eng.SetSysHealthProvider(fakeUnhealthySys{})
	eng.SyncTargets([]model.Target{dom1, dom2, intl1, intl2, v6})

	now := time.Now().UnixMilli()
	okRTT := 15.0
	eng.ObserveICMP(ctx, dom1, model.ICMPMetric{TargetID: dom1.ID, TS: now, IPVersion: "ipv4", Sent: 5, Received: 5, AvgRTT: &okRTT})
	eng.ObserveICMP(ctx, dom2, model.ICMPMetric{TargetID: dom2.ID, TS: now, IPVersion: "ipv4", Sent: 5, Received: 5, AvgRTT: &okRTT})

	for i := 0; i < 3; i++ {
		ts := now + int64(i*1000)
		eng.ObserveICMP(ctx, intl1, model.ICMPMetric{TargetID: intl1.ID, TS: ts, IPVersion: "ipv4", Sent: 5, Received: 0, LossRate: 100})
		eng.ObserveICMP(ctx, intl2, model.ICMPMetric{TargetID: intl2.ID, TS: ts, IPVersion: "ipv4", Sent: 5, Received: 0, LossRate: 100})
		eng.ObserveICMP(ctx, v6, model.ICMPMetric{TargetID: v6.ID, TS: ts, IPVersion: "ipv6", Sent: 5, Received: 0, LossRate: 100})
	}

	open, _ := st.ListOpenIncidents(ctx)
	foundTypes := map[string]model.Incident{}
	for _, inc := range open {
		foundTypes[inc.FaultType] = inc
	}
	for _, want := range []string{"probe_self", "international_issue", "ipv6_issue"} {
		if _, ok := foundTypes[want]; !ok {
			t.Fatalf("expected fault_type=%s in open incidents, got %+v", want, foundTypes)
		}
	}
	// Rule 12 must lower confidence of concurrent L6 international diagnosis!
	if foundTypes["international_issue"].Confidence >= 80 {
		t.Fatalf("expected L1 probe_self to reduce international_issue confidence below 80, got %d", foundTypes["international_issue"].Confidence)
	}

	// Rule 11: Route change latency surge
	prevAvg, curAvg := 20.0, 95.0
	prevTr := &model.RouteTrace{TargetID: dom1.ID, TargetName: dom1.Name, Address: dom1.Address, DestAvgMs: &prevAvg}
	curTr := model.RouteTrace{TargetID: dom1.ID, TargetName: dom1.Name, Address: dom1.Address, TS: now + 5000, PathChanged: true, DestAvgMs: &curAvg, TotalHops: 12}
	eng.ObserveRouteTrace(ctx, curTr, prevTr)
	all, _ := st.ListOpenIncidents(ctx)
	foundRoute := false
	for _, inc := range all {
		if inc.FaultType == "route_change_degradation" {
			foundRoute = true
		}
	}
	if !foundRoute {
		t.Fatal("expected Rule 11 route_change_degradation incident")
	}
}
