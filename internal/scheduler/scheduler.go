package scheduler

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"homenet-monitor/internal/events"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/store"
)

type LiveEvent struct {
	Type     string `json:"type"`
	TargetID int64  `json:"target_id,omitempty"`
	Payload  any    `json:"payload"`
}

// Scheduler runs bounded concurrent probe loops for all enabled targets.
type Scheduler struct {
	st          store.Store
	batcher     *store.BatchWriter
	engine      *events.Engine
	sem         chan struct{}
	onLiveEvent func(ev LiveEvent)

	mu            sync.Mutex
	stopped       bool
	stopOnce      sync.Once
	rootCtx       context.Context
	rootCancel    context.CancelFunc
	targetCancels map[int64]context.CancelFunc
	dnsPrevAns    map[int64][]string
	wg            sync.WaitGroup

	totalProbes     atomic.Int64
	successProbes   atomic.Int64
	lagSumMicros    atomic.Int64
	lagCount        atomic.Int64
	loadTestChecker func() bool
}

func (s *Scheduler) SetLoadTestChecker(fn func() bool) {
	s.mu.Lock()
	s.loadTestChecker = fn
	s.mu.Unlock()
}

func (s *Scheduler) isLoadTestActive() bool {
	s.mu.Lock()
	fn := s.loadTestChecker
	s.mu.Unlock()
	return fn != nil && fn()
}

func New(st store.Store, batcher *store.BatchWriter, engine *events.Engine, maxConcurrent int, onLive func(LiveEvent)) *Scheduler {
	if maxConcurrent <= 0 {
		maxConcurrent = 40
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Scheduler{
		st:            st,
		batcher:       batcher,
		engine:        engine,
		sem:           make(chan struct{}, maxConcurrent),
		onLiveEvent:   onLive,
		rootCtx:       ctx,
		rootCancel:    cancel,
		targetCancels: make(map[int64]context.CancelFunc),
		dnsPrevAns:    make(map[int64][]string),
	}
}

func (s *Scheduler) Start() error {
	return s.Reload(context.Background())
}

func (s *Scheduler) Stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopped = true
		s.rootCancel()
		s.mu.Unlock()
		s.wg.Wait()
	})
}

// Reload reconciles running target loops against the SQLite targets table.
func (s *Scheduler) Reload(ctx context.Context) error {
	targets, err := s.st.ListTargets(ctx)
	if err != nil {
		return err
	}
	s.engine.SyncTargets(targets)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil
	}

	// Cancel all existing loops and restart active ones cleanly to pick up any parameter edits.
	for id, cancel := range s.targetCancels {
		cancel()
		delete(s.targetCancels, id)
	}

	stagger := 0
	for _, t := range targets {
		if !t.Enabled {
			continue
		}
		tCtx, tCancel := context.WithCancel(s.rootCtx)
		s.targetCancels[t.ID] = tCancel
		delay := time.Duration(stagger%20) * 120 * time.Millisecond
		stagger++
		s.wg.Add(1)
		go s.runTargetLoop(tCtx, t, delay)
	}
	slog.Info("scheduler reloaded targets", "active", len(s.targetCancels), "total", len(targets))
	return nil
}

func (s *Scheduler) runTargetLoop(ctx context.Context, t model.Target, initialDelay time.Duration) {
	defer s.wg.Done()

	if initialDelay > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(initialDelay):
		}
	}

	// Execute an initial probe immediately after startup/enable so the dashboard populates quickly.
	s.executeOne(ctx, t, time.Now())

	interval := time.Duration(t.IntervalSec) * time.Second
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case scheduledAt := <-ticker.C:
			s.executeOne(ctx, t, scheduledAt)
		}
	}
}

func (s *Scheduler) executeOne(ctx context.Context, t model.Target, scheduledAt time.Time) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return
	}

	lag := time.Since(scheduledAt)
	if lag > 0 {
		s.lagSumMicros.Add(lag.Microseconds())
		s.lagCount.Add(1)
	}
	s.totalProbes.Add(1)

	switch t.ProbeType {
	case "icmp":
		m := probe.RunICMP(ctx, t)
		if s.isLoadTestActive() {
			m.LoadTestTag = true
		}
		consec := s.engine.ObserveICMP(ctx, t, m)
		m.ConsecutiveLoss = consec
		if m.Received > 0 {
			s.successProbes.Add(1)
		}
		s.batcher.EnqueueICMP(m)
		s.emit(LiveEvent{Type: "icmp_metric", TargetID: t.ID, Payload: m})

	case "tcp":
		m := probe.RunTCP(ctx, t)
		s.engine.ObserveTCP(ctx, t, m)
		if m.Success {
			s.successProbes.Add(1)
		}
		s.batcher.EnqueueTCP(m)
		s.emit(LiveEvent{Type: "tcp_metric", TargetID: t.ID, Payload: m})

	case "dns":
		s.mu.Lock()
		prev := s.dnsPrevAns[t.ID]
		s.mu.Unlock()
		m := probe.RunDNS(ctx, t, prev)
		if len(m.Answers) > 0 {
			s.mu.Lock()
			s.dnsPrevAns[t.ID] = m.Answers
			s.mu.Unlock()
		}
		s.engine.ObserveDNS(ctx, t, m)
		if m.Success {
			s.successProbes.Add(1)
		}
		s.batcher.EnqueueDNS(m)
		s.emit(LiveEvent{Type: "dns_metric", TargetID: t.ID, Payload: m})

	case "http":
		m := probe.RunHTTP(ctx, t)
		s.engine.ObserveHTTP(ctx, t, m)
		if m.Success {
			s.successProbes.Add(1)
		}
		s.batcher.EnqueueHTTP(m)
		s.emit(LiveEvent{Type: "http_metric", TargetID: t.ID, Payload: m})
	}
}

func (s *Scheduler) emit(ev LiveEvent) {
	if s.onLiveEvent != nil {
		s.onLiveEvent(ev)
	}
}

func (s *Scheduler) QueueDepth() int {
	return s.batcher.QueueDepth()
}

func (s *Scheduler) ProbeStats() (successRate float64, avgLagMs float64) {
	tot := s.totalProbes.Load()
	if tot > 0 {
		successRate = float64(s.successProbes.Load()) / float64(tot) * 100.0
	} else {
		successRate = 100.0
	}
	lc := s.lagCount.Load()
	if lc > 0 {
		avgLagMs = float64(s.lagSumMicros.Load()) / float64(lc) / 1000.0
	}
	return successRate, avgLagMs
}
