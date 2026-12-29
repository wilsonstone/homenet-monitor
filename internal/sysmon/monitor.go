package sysmon

import (
	"context"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store"
)

type RuntimeStatsProvider interface {
	QueueDepth() int
	ProbeStats() (successRate float64, avgLagMs float64)
}

type Monitor struct {
	st        store.Store
	dataDir   string
	provider  RuntimeStatsProvider
	startedAt time.Time
	mu        sync.RWMutex
	latest    model.SysMetric
	lastCPU   time.Duration
	lastWall  time.Time
	stopCh    chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

func NewMonitor(st store.Store, dataDir string, provider RuntimeStatsProvider) *Monitor {
	return &Monitor{
		st:        st,
		dataDir:   dataDir,
		provider:  provider,
		startedAt: time.Now(),
		lastWall:  time.Now(),
		stopCh:    make(chan struct{}),
	}
}

func (m *Monitor) Start() {
	m.sampleOnce(context.Background())
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-tk.C:
				m.sampleOnce(context.Background())
			case <-m.stopCh:
				return
			}
		}
	}()
}

func (m *Monitor) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.wg.Wait()
	})
}

func (m *Monitor) Latest() model.SysMetric {
	m.mu.RLock()
	cached := m.latest
	age := time.Since(m.lastWall)
	m.mu.RUnlock()
	// Return cached 30s/5s-smoothed snapshot to avoid sub-millisecond getrusage quantization spikes
	// when called concurrently on every probe completion.
	if cached.TS > 0 && age < 5*time.Second {
		return cached
	}
	return m.collectSnapshot()
}

func (m *Monitor) UptimeSec() int64 {
	return int64(time.Since(m.startedAt).Seconds())
}

func (m *Monitor) collectSnapshot() model.SysMetric {
	m.mu.Lock()
	defer m.mu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	cpuPct := m.measureProcessCPUPct()
	memMB := round2(float64(ms.Sys) / (1024 * 1024))
	if rss := readProcessRSSMB(); rss > 0 {
		memMB = round2(rss)
	}
	diskGB := round2(diskFreeGB(m.dataDir))
	dbMB := round2(float64(m.st.DBSizeBytes()) / (1024 * 1024))

	var qDepth int
	var sr, lag float64
	if m.provider != nil {
		qDepth = m.provider.QueueDepth()
		sr, lag = m.provider.ProbeStats()
	}

	sm := model.SysMetric{
		TS:               time.Now().UnixMilli(),
		CPUPct:           round2(cpuPct),
		MemRSSMB:         memMB,
		Goroutines:       runtime.NumGoroutine(),
		DiskFreeGB:       diskGB,
		DBSizeMB:         dbMB,
		ProbeQueueDepth:  qDepth,
		ProbeSuccessRate: round2(sr),
		ScheduleLagMs:    round2(lag),
		NICErrors:        readLinuxNICErrors(),
		UptimeSec:        m.UptimeSec(),
	}
	m.latest = sm
	return sm
}

func (m *Monitor) sampleOnce(ctx context.Context) {
	sm := m.collectSnapshot()
	_ = m.st.InsertSysMetric(ctx, &sm)
}

func (m *Monitor) measureProcessCPUPct() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	cpuDur := time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond +
		time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
	now := time.Now()
	wall := now.Sub(m.lastWall)
	if wall < 2*time.Second && m.latest.TS > 0 {
		// Never compute CPU % over tiny wall windows where kernel tick quantization causes >100% false spikes
		return m.latest.CPUPct
	}
	prevCPU := m.lastCPU
	m.lastCPU = cpuDur
	m.lastWall = now
	if wall <= 0 || prevCPU == 0 {
		return 0
	}
	delta := cpuDur - prevCPU
	if delta < 0 {
		return 0
	}
	// Normalize against available logical CPUs so multi-core bursts stay on a 0-100% scale
	cores := float64(max(runtime.NumCPU(), 1))
	pct := (float64(delta) / float64(wall) * 100.0) / cores
	if pct > 100.0 {
		pct = 100.0
	}
	return pct
}

func diskFreeGB(dir string) float64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0
	}
	freeBytes := float64(stat.Bavail) * float64(stat.Bsize)
	return freeBytes / (1024 * 1024 * 1024)
}

func readProcessRSSMB() float64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return float64(pages*int64(os.Getpagesize())) / (1024 * 1024)
}

func readLinuxNICErrors() int64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0
	}
	var total int64
	lines := strings.Split(string(data), "\n")
	for i := 2; i < len(lines); i++ {
		parts := strings.Split(lines[i], ":")
		if len(parts) != 2 {
			continue
		}
		if strings.TrimSpace(parts[0]) == "lo" {
			continue
		}
		cols := strings.Fields(parts[1])
		if len(cols) >= 12 {
			rxErr, _ := strconv.ParseInt(cols[2], 10, 64)
			rxDrop, _ := strconv.ParseInt(cols[3], 10, 64)
			txErr, _ := strconv.ParseInt(cols[10], 10, 64)
			txDrop, _ := strconv.ParseInt(cols[11], 10, 64)
			total += rxErr + rxDrop + txErr + txDrop
		}
	}
	return total
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
