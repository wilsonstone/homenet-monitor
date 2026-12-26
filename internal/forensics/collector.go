package forensics

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"homenet-monitor/internal/bootstrap"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/store"
	"homenet-monitor/internal/sysmon"
)

// Collector automatically captures incident forensic bundles with strict concurrency
// limits and cooldown windows to avoid probe storms during network outages.
type Collector struct {
	st        store.Store
	sysMon    *sysmon.Monitor
	sem       chan struct{}
	cooldown  time.Duration
	mu        sync.Mutex
	lastRunBy map[string]time.Time
}

func NewCollector(st store.Store, sysMon *sysmon.Monitor) *Collector {
	return &Collector{
		st:        st,
		sysMon:    sysMon,
		sem:       make(chan struct{}, 2), // max 2 concurrent forensics captures
		cooldown:  5 * time.Minute,
		lastRunBy: make(map[string]time.Time),
	}
}

// CaptureAsync launches a bounded background forensic capture when an incident opens.
func (c *Collector) CaptureAsync(inc model.Incident) {
	c.mu.Lock()
	if prev, ok := c.lastRunBy[inc.FaultType]; ok && time.Since(prev) < c.cooldown {
		c.mu.Unlock()
		return
	}
	c.lastRunBy[inc.FaultType] = time.Now()
	c.mu.Unlock()

	go func() {
		select {
		case c.sem <- struct{}{}:
			defer func() { <-c.sem }()
		default:
			slog.Warn("forensics concurrency cap reached, skipping capture", "event_code", inc.EventCode)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if _, err := c.CaptureNow(ctx, inc); err != nil {
			slog.Warn("forensics capture failed", "event_code", inc.EventCode, "err", err)
		}
	}()
}

// CaptureNow synchronously collects pre-incident 15m data, burst probes, gateway status,
// system/NIC load, route table, DNS check, IPv4/IPv6 connectivity, and MTR traces.
func (c *Collector) CaptureNow(ctx context.Context, inc model.Incident) (*model.IncidentForensics, error) {
	nowMs := time.Now().UnixMilli()
	preFrom := inc.StartedAt - 15*60_000

	// 1. Pre-incident 15m ICMP metrics
	preMetrics, _ := c.st.QueryICMPMetrics(ctx, 0, preFrom, inc.StartedAt, 1500)

	// 2. Gateway status & live probe
	gwIP, gwIface := bootstrap.DetectDefaultGateway()
	gwStatus := map[string]any{
		"gateway_ip": gwIP,
		"interface":  gwIface,
		"reachable":  false,
	}
	if gwIP != "" {
		gRes := probe.RunICMP(ctx, model.Target{
			Name: "默认网关取证", ProbeType: "icmp", Address: gwIP, IPVersion: "ipv4",
			PacketCount: 3, PacketIntervalMs: 150, TimeoutMs: 1200,
		})
		gwStatus["reachable"] = gRes.Received > 0
		gwStatus["loss_rate"] = gRes.LossRate
		gwStatus["avg_rtt_ms"] = gRes.AvgRTT
		gwStatus["error"] = gRes.ErrorMsg
	}

	// 3. System & NIC snapshot
	sysSnap := map[string]any{}
	if c.sysMon != nil {
		sm := c.sysMon.Latest()
		sysSnap = map[string]any{
			"cpu_pct":         sm.CPUPct,
			"mem_rss_mb":      sm.MemRSSMB,
			"goroutines":      sm.Goroutines,
			"disk_free_gb":    sm.DiskFreeGB,
			"db_size_mb":      sm.DBSizeMB,
			"schedule_lag_ms": sm.ScheduleLagMs,
			"nic_errors":      sm.NICErrors,
			"uptime_sec":      sm.UptimeSec,
		}
	}
	ifaces := bootstrap.ListInterfaces()
	nicSnap := make([]map[string]any, 0, len(ifaces))
	for _, ifc := range ifaces {
		nicSnap = append(nicSnap, map[string]any{
			"name":  ifc.Name,
			"mac":   ifc.MAC,
			"mtu":   ifc.MTU,
			"up":    ifc.IsUp,
			"ipv4s": ifc.IPv4s,
			"ipv6s": ifc.IPv6s,
		})
	}

	// 4. Local route table snapshot
	routeTable := readLocalRouteTable()

	// 5. Dual-stack IPv4 / IPv6 quick connectivity check + DNS check
	v4Probe := probe.RunICMP(ctx, model.Target{
		Name: "IPv4连通性取证", ProbeType: "icmp", Address: "223.5.5.5", IPVersion: "ipv4",
		PacketCount: 2, PacketIntervalMs: 150, TimeoutMs: 1500,
	})
	v6Probe := probe.RunICMP(ctx, model.Target{
		Name: "IPv6连通性取证", ProbeType: "icmp", Address: "2400:3200::1", IPVersion: "ipv6",
		PacketCount: 2, PacketIntervalMs: 150, TimeoutMs: 1500,
	})
	dnsCheck := probe.RunDNS(ctx, model.Target{
		Name: "DNS取证", ProbeType: "dns", Address: "223.5.5.5", Port: 53,
		DNSProtocol: "udp", DNSQueryDomain: "www.baidu.com", DNSRecordType: "A", TimeoutMs: 2000,
	}, nil)

	// 6. High-frequency burst probe during incident (bounded: max 2 targets × 2 bursts)
	targets, _ := c.st.ListTargets(ctx)
	targetMap := make(map[int64]model.Target, len(targets))
	for _, t := range targets {
		targetMap[t.ID] = t
	}
	burstTargets := make([]model.Target, 0, 2)
	for _, id := range inc.AffectedTargetIDs {
		if t, ok := targetMap[id]; ok && t.ProbeType == "icmp" {
			burstTargets = append(burstTargets, t)
			if len(burstTargets) >= 2 {
				break
			}
		}
	}
	if len(burstTargets) == 0 {
		for _, t := range targets {
			if t.Enabled && t.ProbeType == "icmp" && t.IsCore {
				burstTargets = append(burstTargets, t)
				if len(burstTargets) >= 2 {
					break
				}
			}
		}
	}

	duringMetrics := make([]model.ICMPMetric, 0, 6)
	for _, bt := range burstTargets {
		bt.PacketCount = 3
		bt.PacketIntervalMs = 150
		bt.TimeoutMs = 1500
		duringMetrics = append(duringMetrics, probe.RunICMP(ctx, bt))
	}

	// 7. Bounded MTR trace (max 1-2 targets to respect traffic budget)
	mtrTraces := make([]model.RouteTrace, 0, 2)
	for i, bt := range burstTargets {
		if i >= 1 {
			break
		}
		prev, _ := c.st.LatestRouteTraceFor(ctx, bt.ID, bt.Address, bt.IPVersion, "icmp")
		tr := probe.RunMTR(ctx, probe.MTRConfig{
			TargetID:    bt.ID,
			TargetName:  bt.Name,
			Address:     bt.Address,
			IPVersion:   bt.IPVersion,
			Protocol:    "icmp",
			MaxHops:     20,
			Rounds:      3,
			TimeoutMs:   1000,
			TriggerType: "incident",
		}, prev)
		if err := c.st.InsertRouteTrace(ctx, &tr); err == nil {
			mtrTraces = append(mtrTraces, tr)
		}
	}

	bundle := &model.IncidentForensics{
		IncidentID:       inc.ID,
		EventCode:        inc.EventCode,
		CapturedAt:       nowMs,
		GatewayStatus:    gwStatus,
		SystemSnapshot:   sysSnap,
		NICSnapshot:      nicSnap,
		RouteTable:       routeTable,
		DNSChecks:        []model.DNSMetric{dnsCheck},
		MTRTraces:        mtrTraces,
		IPv4OK:           v4Probe.Received > 0,
		IPv6OK:           v6Probe.Received > 0,
		PreMetrics:       preMetrics,
		DuringMetrics:    duringMetrics,
		PostMetrics:      []model.ICMPMetric{},
		PreMetricsCount:  len(preMetrics),
		DuringCount:      len(duringMetrics),
		PostMetricsCount: 0,
	}

	if err := c.st.UpsertIncidentForensics(ctx, bundle); err != nil {
		return nil, err
	}
	slog.Info("forensics bundle captured", "event_code", inc.EventCode, "mtr_traces", len(mtrTraces), "pre_metrics", len(preMetrics))
	return bundle, nil
}

// RefreshPostRecovery attaches post-recovery 15-minute metrics once an incident is resolved.
func (c *Collector) RefreshPostRecovery(ctx context.Context, inc model.Incident) {
	if inc.ResolvedAt == nil {
		return
	}
	existing, err := c.st.GetIncidentForensics(ctx, inc.ID)
	if err != nil || existing == nil {
		return
	}
	postTo := *inc.ResolvedAt + 15*60_000
	postRows, _ := c.st.QueryICMPMetrics(ctx, 0, *inc.ResolvedAt, postTo, 1500)
	durRows, _ := c.st.QueryICMPMetrics(ctx, 0, inc.StartedAt, *inc.ResolvedAt, 1500)
	if len(durRows) > len(existing.DuringMetrics) {
		existing.DuringMetrics = durRows
	}
	nowMs := time.Now().UnixMilli()
	existing.PostMetrics = postRows
	existing.PostCapturedAt = &nowMs
	_ = c.st.UpsertIncidentForensics(ctx, existing)
}

func readLocalRouteTable() []string {
	if runtime.GOOS == "linux" {
		f, err := os.Open("/proc/net/route")
		if err != nil {
			return []string{"无法读取 /proc/net/route"}
		}
		defer f.Close()
		out := []string{}
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 8 {
				continue
			}
			dst := hexToIPv4(fields[1])
			gw := hexToIPv4(fields[2])
			mask := hexToIPv4(fields[7])
			out = append(out, fmt.Sprintf("dev=%s dst=%s mask=%s gw=%s metric=%s", fields[0], dst, mask, gw, fields[6]))
			if len(out) >= 20 {
				break
			}
		}
		return out
	}
	gw, iface := bootstrap.DetectDefaultGateway()
	if gw != "" {
		return []string{fmt.Sprintf("default via %s dev %s", gw, iface)}
	}
	return []string{"non-linux route summary unavailable"}
}

func hexToIPv4(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 4 {
		return h
	}
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}
