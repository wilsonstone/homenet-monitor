package retention

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"sort"
	"sync"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/store"
)

const SettingKeyRetention = "retention_policy"

// Manager runs periodic multi-granularity rollups (1m, 5m, 1h, 1d) using exact raw RTT samples
// for P95/P99 computation, and prunes expired data according to the configured retention policy.
type Manager struct {
	st       store.Store
	mu       sync.RWMutex
	policy   model.RetentionPolicy
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func NewManager(st store.Store) *Manager {
	m := &Manager{
		st:     st,
		policy: model.DefaultRetentionPolicy(),
		stopCh: make(chan struct{}),
	}
	if raw, _, ok, err := st.GetSetting(context.Background(), SettingKeyRetention); err == nil && ok {
		var p model.RetentionPolicy
		if json.Unmarshal([]byte(raw), &p) == nil && p.RawDays > 0 {
			m.policy = p
		}
	}
	return m
}

func (m *Manager) GetPolicy() model.RetentionPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policy
}

func (m *Manager) SetPolicy(ctx context.Context, p model.RetentionPolicy) error {
	if p.RawDays < 1 {
		p.RawDays = 1
	}
	if p.Rollup1mDays < 7 {
		p.Rollup1mDays = 7
	}
	if p.Rollup5mDays < 30 {
		p.Rollup5mDays = 30
	}
	if p.Rollup1hDays < 90 {
		p.Rollup1hDays = 90
	}
	if p.IncidentsDays < 30 {
		p.IncidentsDays = 30
	}
	raw, _ := json.Marshal(p)
	if err := m.st.SetSetting(ctx, SettingKeyRetention, string(raw), false); err != nil {
		return err
	}
	m.mu.Lock()
	m.policy = p
	m.mu.Unlock()
	return nil
}

func (m *Manager) Start() {
	m.wg.Add(1)
	go m.loop()
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.wg.Wait()
	})
}

func (m *Manager) loop() {
	defer m.wg.Done()
	rollupTicker := time.NewTicker(1 * time.Minute)
	pruneTicker := time.NewTicker(1 * time.Hour)
	defer rollupTicker.Stop()
	defer pruneTicker.Stop()

	tickCount := 0
	for {
		select {
		case <-rollupTicker.C:
			tickCount++
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := m.runScheduledRollups(ctx, time.Now(), tickCount); err != nil {
				slog.Warn("rollup run failed", "err", err)
			}
			cancel()
		case <-pruneTicker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			if _, err := m.RunMaintenance(ctx); err != nil {
				slog.Warn("retention prune failed", "err", err)
			}
			cancel()
		case <-m.stopCh:
			return
		}
	}
}

func (m *Manager) runScheduledRollups(ctx context.Context, now time.Time, tick int) error {
	grans := []string{"1m"}
	if tick%5 == 0 {
		grans = append(grans, "5m")
	}
	if tick%15 == 0 {
		grans = append(grans, "1h")
	}
	if tick%60 == 0 {
		grans = append(grans, "1d")
	}
	return m.runRollupsFor(ctx, now, grans)
}

// RunMaintenance executes all rollups, prunes expired rows, and checkpoints SQLite WAL.
func (m *Manager) RunMaintenance(ctx context.Context) (int64, error) {
	now := time.Now()
	_ = m.RunRollups(ctx, now)
	deleted, err := m.st.PruneExpiredData(ctx, m.GetPolicy(), now.UnixMilli())
	if err != nil {
		return deleted, err
	}
	_ = m.st.Checkpoint(ctx)
	return deleted, nil
}

// RunRollups aggregates raw metrics into 1m, 5m, 1h, and 1d buckets.
// P95 and P99 are always calculated from pooled raw RTT samples within the bucket.
func (m *Manager) RunRollups(ctx context.Context, now time.Time) error {
	return m.runRollupsFor(ctx, now, []string{"1m", "5m", "1h", "1d"})
}

func (m *Manager) runRollupsFor(ctx context.Context, now time.Time, grans []string) error {
	targets, err := m.st.ListTargets(ctx)
	if err != nil || len(targets) == 0 {
		return err
	}
	nowMs := now.UnixMilli()

	type spec struct {
		winMs  int64
		lookMs int64
	}
	specMap := map[string]spec{
		"1m": {60_000, 3 * 60_000},
		"5m": {5 * 60_000, 15 * 60_000},
		"1h": {60 * 60_000, 2 * 60 * 60_000},
		"1d": {24 * 60 * 60_000, 26 * 60 * 60_000},
	}

	var batch []model.MetricRollup
	for _, gran := range grans {
		sp, ok := specMap[gran]
		if !ok {
			continue
		}
		fromMs := ((nowMs - sp.lookMs) / sp.winMs) * sp.winMs
		for _, t := range targets {
			switch t.ProbeType {
			case "icmp":
				rows, err := m.st.QueryICMPMetrics(ctx, t.ID, fromMs, nowMs, 0)
				if err != nil || len(rows) == 0 {
					continue
				}
				batch = append(batch, aggregateICMPBuckets(gran, t.ID, sp.winMs, rows)...)
			case "tcp":
				rows, err := m.st.QueryTCPMetrics(ctx, t.ID, fromMs, nowMs, 0)
				if err != nil || len(rows) == 0 {
					continue
				}
				batch = append(batch, aggregateTCPBuckets(gran, t.ID, sp.winMs, rows)...)
			case "dns":
				rows, err := m.st.QueryDNSMetrics(ctx, t.ID, fromMs, nowMs, 0)
				if err != nil || len(rows) == 0 {
					continue
				}
				batch = append(batch, aggregateDNSBuckets(gran, t.ID, sp.winMs, rows)...)
			case "http":
				rows, err := m.st.QueryHTTPMetrics(ctx, t.ID, fromMs, nowMs, 0)
				if err != nil || len(rows) == 0 {
					continue
				}
				batch = append(batch, aggregateHTTPBuckets(gran, t.ID, sp.winMs, rows)...)
			}
		}
	}
	if len(batch) == 0 {
		return nil
	}
	return m.st.UpsertRollups(ctx, batch)
}

func aggregateICMPBuckets(gran string, targetID, winMs int64, rows []model.ICMPMetric) []model.MetricRollup {
	buckets := make(map[int64][]model.ICMPMetric)
	for _, r := range rows {
		b := (r.TS / winMs) * winMs
		buckets[b] = append(buckets[b], r)
	}
	out := make([]model.MetricRollup, 0, len(buckets))
	for bts, list := range buckets {
		sum := probe.ComputeICMPWindowSummary(list)
		var avail, loss float64
		if sum.Availability != nil {
			avail = *sum.Availability
		}
		if sum.LossRate != nil {
			loss = *sum.LossRate
		}
		out = append(out, model.MetricRollup{
			Granularity:  gran,
			TargetID:     targetID,
			ProbeType:    "icmp",
			BucketTS:     bts,
			SampleCount:  sum.SampleCycles,
			SuccessCount: sum.SuccessCycles,
			Availability: avail,
			AvgLoss:      loss,
			MinRTT:       sum.MinRTT,
			MaxRTT:       sum.MaxRTT,
			AvgRTT:       sum.AvgRTT,
			MedianRTT:    sum.MedianRTT,
			P95RTT:       sum.P95RTT,
			P99RTT:       sum.P99RTT,
			AvgJitter:    sum.AvgJitter,
		})
	}
	return out
}

func buildSimpleRollup(gran string, targetID int64, ptype string, bts int64, total, okCnt int, rtts []float64) model.MetricRollup {
	avail := math.Round(float64(okCnt)/float64(total)*10000) / 100
	loss := math.Round((100.0-avail)*100) / 100
	ru := model.MetricRollup{
		Granularity:  gran,
		TargetID:     targetID,
		ProbeType:    ptype,
		BucketTS:     bts,
		SampleCount:  total,
		SuccessCount: okCnt,
		Availability: avail,
		AvgLoss:      loss,
	}
	if len(rtts) > 0 {
		sort.Float64s(rtts)
		var sum float64
		for _, v := range rtts {
			sum += v
		}
		minV := rtts[0]
		maxV := rtts[len(rtts)-1]
		avgV := math.Round(sum/float64(len(rtts))*1000) / 1000
		medV := math.Round(probe.PercentileSorted(rtts, 50)*1000) / 1000
		p95V := math.Round(probe.PercentileSorted(rtts, 95)*1000) / 1000
		p99V := math.Round(probe.PercentileSorted(rtts, 99)*1000) / 1000
		ru.MinRTT = &minV
		ru.MaxRTT = &maxV
		ru.AvgRTT = &avgV
		ru.MedianRTT = &medV
		ru.P95RTT = &p95V
		ru.P99RTT = &p99V
	}
	return ru
}

func aggregateTCPBuckets(gran string, targetID, winMs int64, rows []model.TCPMetric) []model.MetricRollup {
	buckets := make(map[int64][]model.TCPMetric)
	for _, r := range rows {
		b := (r.TS / winMs) * winMs
		buckets[b] = append(buckets[b], r)
	}
	out := make([]model.MetricRollup, 0, len(buckets))
	for bts, list := range buckets {
		var okCnt int
		rtts := make([]float64, 0, len(list))
		for _, r := range list {
			if r.Success {
				okCnt++
				if r.ConnectMs != nil {
					rtts = append(rtts, *r.ConnectMs)
				}
			}
		}
		out = append(out, buildSimpleRollup(gran, targetID, "tcp", bts, len(list), okCnt, rtts))
	}
	return out
}

func aggregateDNSBuckets(gran string, targetID, winMs int64, rows []model.DNSMetric) []model.MetricRollup {
	buckets := make(map[int64][]model.DNSMetric)
	for _, r := range rows {
		b := (r.TS / winMs) * winMs
		buckets[b] = append(buckets[b], r)
	}
	out := make([]model.MetricRollup, 0, len(buckets))
	for bts, list := range buckets {
		var okCnt int
		rtts := make([]float64, 0, len(list))
		for _, r := range list {
			if r.Success {
				okCnt++
				if r.LatencyMs != nil {
					rtts = append(rtts, *r.LatencyMs)
				}
			}
		}
		out = append(out, buildSimpleRollup(gran, targetID, "dns", bts, len(list), okCnt, rtts))
	}
	return out
}

func aggregateHTTPBuckets(gran string, targetID, winMs int64, rows []model.HTTPMetric) []model.MetricRollup {
	buckets := make(map[int64][]model.HTTPMetric)
	for _, r := range rows {
		b := (r.TS / winMs) * winMs
		buckets[b] = append(buckets[b], r)
	}
	out := make([]model.MetricRollup, 0, len(buckets))
	for bts, list := range buckets {
		var okCnt int
		rtts := make([]float64, 0, len(list))
		for _, r := range list {
			if r.Success {
				okCnt++
				rtts = append(rtts, r.TotalMs)
			}
		}
		out = append(out, buildSimpleRollup(gran, targetID, "http", bts, len(list), okCnt, rtts))
	}
	return out
}
