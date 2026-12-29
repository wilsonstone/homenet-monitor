package speedtest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/notify"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/store"
)

const SettingKeySpeedtestConfig = "speedtest_config"

var (
	validHostRe     = regexp.MustCompile(`^[a-zA-Z0-9._:\-\[\]]{1,253}$`)
	validServerIDRe = regexp.MustCompile(`^[0-9]{1,12}$`)
	validHHMMRe     = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
)

// WANLoadProvider supplies current WAN traffic (Mbps) for high-load deferral.
type WANLoadProvider interface {
	CurrentWANMbps() (rxMbps float64, txMbps float64, ok bool)
}

// ToolStatus reports which external CLI tools are available on the host.
type ToolStatus struct {
	HTTPBuiltin   bool   `json:"http_builtin"`
	SpeedtestCLI  bool   `json:"speedtest_cli"`
	SpeedtestBin  string `json:"speedtest_bin,omitempty"`
	Iperf3        bool   `json:"iperf3"`
	LicenseNotice string `json:"license_notice"`
}

type Manager struct {
	st          store.Store
	notifier    *notify.Manager
	wanProvider WANLoadProvider
	onResult    func(res model.SpeedtestResult)

	mu         sync.RWMutex
	cfg        model.SpeedtestConfig
	lastRunDay map[string]string // "HH:MM" -> "YYYY-MM-DD"
	active     atomic.Bool
	runMu      sync.Mutex

	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func NewManager(st store.Store, notifier *notify.Manager, onResult func(model.SpeedtestResult)) *Manager {
	m := &Manager{
		st:         st,
		notifier:   notifier,
		onResult:   onResult,
		cfg:        model.DefaultSpeedtestConfig(),
		lastRunDay: make(map[string]string),
		stopCh:     make(chan struct{}),
	}
	m.loadConfig(context.Background())
	return m
}

func (m *Manager) SetWANLoadProvider(p WANLoadProvider) {
	m.mu.Lock()
	m.wanProvider = p
	m.mu.Unlock()
}

// IsLoadTestActive returns true while a speedtest or bufferbloat saturation test is running.
// Used by scheduler/events to tag probes with load_test_tag and prevent false outage alarms.
func (m *Manager) IsLoadTestActive() bool {
	return m.active.Load()
}

func (m *Manager) DetectTools() ToolStatus {
	ts := ToolStatus{
		HTTPBuiltin:   true,
		LicenseNotice: "内置 HTTP 测速无需外部依赖；如使用 Speedtest CLI (Ookla) 或 iperf3，需由用户遵守各自开源/商业许可条款并自行在宿主机或容器中安装。",
	}
	if p, err := exec.LookPath("speedtest"); err == nil {
		ts.SpeedtestCLI = true
		ts.SpeedtestBin = p
	} else if p, err := exec.LookPath("speedtest-cli"); err == nil {
		ts.SpeedtestCLI = true
		ts.SpeedtestBin = p
	}
	if _, err := exec.LookPath("iperf3"); err == nil {
		ts.Iperf3 = true
	}
	return ts
}

func (m *Manager) loadConfig(ctx context.Context) {
	raw, _, ok, err := m.st.GetSetting(ctx, SettingKeySpeedtestConfig)
	if err != nil || !ok || raw == "" {
		return
	}
	var c model.SpeedtestConfig
	if json.Unmarshal([]byte(raw), &c) == nil {
		normalizeConfig(&c)
		m.mu.Lock()
		m.cfg = c
		m.mu.Unlock()
	}
}

func (m *Manager) GetConfig() model.SpeedtestConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *Manager) SaveConfig(ctx context.Context, c model.SpeedtestConfig) (model.SpeedtestConfig, error) {
	if err := validateAndNormalizeConfig(&c); err != nil {
		return model.SpeedtestConfig{}, err
	}
	raw, _ := json.Marshal(c)
	if err := m.st.SetSetting(ctx, SettingKeySpeedtestConfig, string(raw), false); err != nil {
		return model.SpeedtestConfig{}, err
	}
	m.mu.Lock()
	m.cfg = c
	m.mu.Unlock()
	return c, nil
}

func normalizeConfig(c *model.SpeedtestConfig) {
	def := model.DefaultSpeedtestConfig()
	if c.ContractDownMbps <= 0 {
		c.ContractDownMbps = def.ContractDownMbps
	}
	if c.ContractUpMbps <= 0 {
		c.ContractUpMbps = def.ContractUpMbps
	}
	if c.Provider == "" {
		c.Provider = "http"
	}
	if c.Concurrency < 1 {
		c.Concurrency = 4
	}
	if c.Concurrency > 16 {
		c.Concurrency = 16
	}
	if c.DurationSec < 3 {
		c.DurationSec = 8
	}
	if c.DurationSec > 20 {
		c.DurationSec = 20
	}
	if c.IperfPort <= 0 || c.IperfPort > 65535 {
		c.IperfPort = 5201
	}
	if c.DailyBudgetMB <= 0 {
		c.DailyBudgetMB = def.DailyBudgetMB
	}
	if c.HighLoadDeferPct <= 0 || c.HighLoadDeferPct > 100 {
		c.HighLoadDeferPct = 40
	}
	if strings.TrimSpace(c.ProbeTargetAddress) == "" {
		c.ProbeTargetAddress = def.ProbeTargetAddress
	}
	if c.BufferbloatGrades.APlusMaxMs <= 0 {
		c.BufferbloatGrades = model.DefaultBufferbloatGrades()
	}
}

func validateAndNormalizeConfig(c *model.SpeedtestConfig) error {
	normalizeConfig(c)
	switch c.Provider {
	case "http", "speedtest_cli", "iperf3":
	default:
		return errors.New("不支持的测速方式，仅支持 http / speedtest_cli / iperf3")
	}
	if c.DownloadURL != "" {
		u, err := url.Parse(c.DownloadURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("HTTP 下载测速 URL 必须为合法的 http:// 或 https:// 地址")
		}
	}
	if c.UploadURL != "" {
		u, err := url.Parse(c.UploadURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("HTTP 上传测速 URL 必须为合法的 http:// 或 https:// 地址")
		}
	}
	if c.IperfHost != "" && !validHostRe.MatchString(c.IperfHost) {
		return errors.New("iperf3 服务器地址包含非法字符")
	}
	if c.SpeedtestServerID != "" && !validServerIDRe.MatchString(c.SpeedtestServerID) {
		return errors.New("Speedtest 服务器 ID 必须为纯数字")
	}
	if !validHostRe.MatchString(c.ProbeTargetAddress) {
		return errors.New("延迟基准探测目标地址包含非法字符")
	}
	cleanTimes := make([]string, 0, len(c.ScheduleTimes))
	for _, t := range c.ScheduleTimes {
		t = strings.TrimSpace(t)
		if validHHMMRe.MatchString(t) {
			cleanTimes = append(cleanTimes, t)
		}
	}
	c.ScheduleTimes = cleanTimes
	return nil
}

func (m *Manager) Start() {
	m.wg.Add(1)
	go m.schedulerLoop()
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.wg.Wait()
	})
}

func (m *Manager) schedulerLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-ticker.C:
			cfg := m.GetConfig()
			if !cfg.AutoEnabled || len(cfg.ScheduleTimes) == 0 {
				continue
			}
			hhmm := now.Format("15:04")
			today := now.Format("2006-01-02")
			matched := false
			for _, slot := range cfg.ScheduleTimes {
				if slot == hhmm {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			m.mu.Lock()
			already := m.lastRunDay[hhmm] == today
			if !already {
				m.lastRunDay[hhmm] = today
			}
			m.mu.Unlock()
			if already {
				continue
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				if _, err := m.Run(ctx, RunRequest{TriggerType: "scheduled"}); err != nil {
					slog.Warn("scheduled speedtest skipped or failed", "err", err)
				}
			}()
		}
	}
}

type RunRequest struct {
	TriggerType   string `json:"trigger_type"` // manual, scheduled, bufferbloat
	Provider      string `json:"provider"`     // optional override
	IsBufferbloat bool   `json:"is_bufferbloat"`
	Force         bool   `json:"force"` // manual bypasses high-load defer (never bypasses daily budget unless budget=0)
}

func periodTagFor(t time.Time) string {
	h := t.Hour()
	switch {
	case h >= 7 && h < 10:
		return "morning_peak"
	case h >= 19 && h < 23:
		return "evening_peak"
	case h >= 10 && h < 19:
		return "daytime"
	default:
		return "night"
	}
}

func (m *Manager) TodayUsageMB(ctx context.Context) float64 {
	now := time.Now()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).UnixMilli()
	used, _ := m.st.DailySpeedtestBytes(ctx, dayStart)
	return float64(used) / (1024 * 1024)
}

// Run executes a real speedtest or 4-phase Bufferbloat test with load_test_tag protection.
func (m *Manager) Run(ctx context.Context, req RunRequest) (model.SpeedtestResult, error) {
	if !m.runMu.TryLock() {
		return model.SpeedtestResult{}, errors.New("当前已有测速或 Bufferbloat 任务正在执行，请稍候完成后再试")
	}
	defer m.runMu.Unlock()

	cfg := m.GetConfig()
	if req.Provider != "" {
		cfg.Provider = req.Provider
	}
	if req.TriggerType == "" {
		if req.IsBufferbloat {
			req.TriggerType = "bufferbloat"
		} else {
			req.TriggerType = "manual"
		}
	}

	now := time.Now()
	res := model.SpeedtestResult{
		TS:            now.UnixMilli(),
		TriggerType:   req.TriggerType,
		Provider:      cfg.Provider,
		PeriodTag:     periodTagFor(now),
		IsBufferbloat: req.IsBufferbloat,
	}

	// 1. Check daily traffic budget
	usedMB := m.TodayUsageMB(ctx)
	if cfg.DailyBudgetMB > 0 && usedMB >= float64(cfg.DailyBudgetMB) {
		res.DeferredReason = fmt.Sprintf("今日已消耗测速流量 %.1f MB，达到每日上限 %d MB，任务已跳过", usedMB, cfg.DailyBudgetMB)
		_ = m.st.InsertSpeedtestResult(ctx, &res)
		return res, errors.New(res.DeferredReason)
	}

	// 2. High-load auto-deferral for scheduled tests (when SNMP WAN traffic exceeds threshold)
	m.mu.RLock()
	wanP := m.wanProvider
	m.mu.RUnlock()
	if !req.Force && req.TriggerType == "scheduled" && wanP != nil {
		if rx, tx, ok := wanP.CurrentWANMbps(); ok {
			downPct := 0.0
			upPct := 0.0
			if cfg.ContractDownMbps > 0 {
				downPct = (rx / cfg.ContractDownMbps) * 100
			}
			if cfg.ContractUpMbps > 0 {
				upPct = (tx / cfg.ContractUpMbps) * 100
			}
			if downPct >= cfg.HighLoadDeferPct || upPct >= cfg.HighLoadDeferPct {
				res.DeferredReason = fmt.Sprintf("检测到家庭网络正在高负载使用（WAN 下载 %.1f Mbps / 上传 %.1f Mbps，超过 %.0f%% 避让阈值），本次自动测速已延迟跳过",
					rx, tx, cfg.HighLoadDeferPct)
				_ = m.st.InsertSpeedtestResult(ctx, &res)
				return res, nil
			}
		}
	}

	// Mark active load test so concurrent ICMP probes carry load_test_tag=true and never trigger false outages
	m.active.Store(true)
	defer m.active.Store(false)

	remainingBytes := int64(float64(cfg.DailyBudgetMB)*1024*1024) - int64(usedMB*1024*1024)
	if remainingBytes < 8*1024*1024 {
		remainingBytes = 8 * 1024 * 1024
	}

	var runErr error
	if req.IsBufferbloat {
		runErr = m.runBufferbloat(ctx, cfg, remainingBytes, &res)
	} else {
		switch cfg.Provider {
		case "speedtest_cli":
			runErr = m.runSpeedtestCLI(ctx, cfg, &res)
		case "iperf3":
			runErr = m.runIperf3(ctx, cfg, &res)
		default:
			res.Provider = "http"
			runErr = m.runHTTPSpeedtest(ctx, cfg, remainingBytes, &res)
		}
	}

	if runErr != nil {
		res.ErrorMsg = runErr.Error()
	}

	// Compute bandwidth compliance against contracted speeds
	if res.ErrorMsg == "" && res.DeferredReason == "" {
		if cfg.ContractDownMbps > 0 && res.DownloadMbps > 0 {
			c := math.Round((res.DownloadMbps/cfg.ContractDownMbps)*1000) / 10
			res.DownCompliancePct = &c
		}
		if cfg.ContractUpMbps > 0 && res.UploadMbps > 0 {
			c := math.Round((res.UploadMbps/cfg.ContractUpMbps)*1000) / 10
			res.UpCompliancePct = &c
		}
	}

	if err := m.st.InsertSpeedtestResult(ctx, &res); err != nil {
		slog.Warn("failed to persist speedtest result", "err", err)
	}
	if m.onResult != nil {
		m.onResult(res)
	}

	// Trigger Alert Rule speedtest_below_80 if contracted bandwidth compliance is below 80%
	if m.notifier != nil && res.ErrorMsg == "" && res.DeferredReason == "" {
		belowDown := res.DownCompliancePct != nil && *res.DownCompliancePct < 80
		belowUp := res.UpCompliancePct != nil && *res.UpCompliancePct < 80
		if belowDown || belowUp {
			code := fmt.Sprintf("SPD-%s", time.Now().Format("20060102-150405"))
			msg := fmt.Sprintf("测速方式: %s (%s)\n下载实测: %.1f Mbps (签约 %.0f Mbps)\n上传实测: %.1f Mbps (签约 %.0f Mbps)",
				res.Provider, res.ServerName, res.DownloadMbps, cfg.ContractDownMbps, res.UploadMbps, cfg.ContractUpMbps)
			m.notifier.NotifyRuleEvent(ctx, "speedtest_below_80", code, "warning", "宽带测速低于签约带宽 80%", msg, false)
		}
	}

	return res, runErr
}

// --- RTT sampler during idle & load phases ---

type rttSampler struct {
	target string
	mu     sync.Mutex
	rtts   []float64
	sent   int
	stop   chan struct{}
	wg     sync.WaitGroup
}

func startRTTSampler(target string) *rttSampler {
	s := &rttSampler{
		target: target,
		stop:   make(chan struct{}),
	}
	s.wg.Add(1)
	go s.loop()
	return s
}

func (s *rttSampler) loop() {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	probeOnce := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
		defer cancel()
		// Try ICMP single echo first; fall back to TCP:443 / TCP:53 if ICMP unavailable
		t := model.Target{
			Address:          s.target,
			ProbeType:        "icmp",
			IPVersion:        "auto",
			TimeoutMs:        800,
			PacketCount:      1,
			PacketIntervalMs: 100,
		}
		m := probe.RunICMP(ctx, t)
		var rtt *float64
		if m.Received > 0 && m.AvgRTT != nil {
			rtt = m.AvgRTT
		} else {
			// Fallback TCP connect to port 53 or 443
			port := 443
			if net.ParseIP(s.target) != nil {
				port = 53
			}
			tm := probe.RunTCP(ctx, model.Target{Address: s.target, Port: port, IPVersion: "auto", TimeoutMs: 800})
			if tm.Success && tm.ConnectMs != nil {
				rtt = tm.ConnectMs
			}
		}
		s.mu.Lock()
		s.sent++
		if rtt != nil {
			s.rtts = append(s.rtts, *rtt)
		}
		s.mu.Unlock()
	}

	probeOnce()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			probeOnce()
		}
	}
}

func (s *rttSampler) Stop() (medianMs *float64, jitterMs *float64, lossPct float64) {
	close(s.stop)
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sent == 0 {
		return nil, nil, 0
	}
	lossPct = math.Round(float64(s.sent-len(s.rtts))/float64(s.sent)*1000) / 10
	if len(s.rtts) == 0 {
		return nil, nil, lossPct
	}
	sorted := append([]float64(nil), s.rtts...)
	sort.Float64s(sorted)
	med := sorted[len(sorted)/2]
	med = math.Round(med*100) / 100
	var jitPtr *float64
	if len(s.rtts) >= 2 {
		sum := 0.0
		for i := 1; i < len(s.rtts); i++ {
			sum += math.Abs(s.rtts[i] - s.rtts[i-1])
		}
		j := math.Round((sum/float64(len(s.rtts)-1))*100) / 100
		jitPtr = &j
	}
	return &med, jitPtr, lossPct
}

// --- Built-in Pure-Go HTTP Speedtest ---

func (m *Manager) runHTTPSpeedtest(ctx context.Context, cfg model.SpeedtestConfig, maxBytes int64, res *model.SpeedtestResult) error {
	if cfg.DownloadURL == "" {
		return errors.New("未配置 HTTP 下载测速 URL")
	}
	u, err := url.Parse(cfg.DownloadURL)
	if err != nil {
		return err
	}
	res.ServerName = u.Host

	// Phase 1: Idle RTT (2s)
	idleSampler := startRTTSampler(cfg.ProbeTargetAddress)
	select {
	case <-time.After(2 * time.Second):
	case <-ctx.Done():
		idleSampler.Stop()
		return ctx.Err()
	}
	idleMed, idleJit, idleLoss := idleSampler.Stop()
	res.IdleRTTMs = idleMed
	res.JitterMs = idleJit
	res.LossPct = idleLoss

	// Phase 2: Concurrent HTTP Download with simultaneous RTT sampling
	dur := time.Duration(cfg.DurationSec) * time.Second
	dlSampler := startRTTSampler(cfg.ProbeTargetAddress)
	dlMbps, dlBytes, dlErr := runHTTPDownload(ctx, cfg.DownloadURL, cfg.Concurrency, dur, maxBytes/2)
	dlMed, _, dlLoss := dlSampler.Stop()
	res.BytesUsed += dlBytes
	res.DownloadMbps = dlMbps
	res.DownLoadedRTTMs = dlMed
	if dlLoss > res.LossPct {
		res.LossPct = dlLoss
	}
	if dlErr != nil && dlBytes == 0 {
		return fmt.Errorf("HTTP 下载测速失败: %w", dlErr)
	}
	if idleMed != nil && dlMed != nil {
		d := math.Round((*dlMed-*idleMed)*100) / 100
		res.DownDeltaMs = &d
	}

	// Phase 3: Optional HTTP Upload if UploadURL configured
	if cfg.UploadURL != "" {
		ulSampler := startRTTSampler(cfg.ProbeTargetAddress)
		ulDur := dur
		if ulDur > 6*time.Second {
			ulDur = 6 * time.Second
		}
		ulMbps, ulBytes, _ := runHTTPUpload(ctx, cfg.UploadURL, min(cfg.Concurrency, 4), ulDur, maxBytes/4)
		ulMed, _, _ := ulSampler.Stop()
		res.BytesUsed += ulBytes
		res.UploadMbps = ulMbps
		res.UpLoadedRTTMs = ulMed
		if idleMed != nil && ulMed != nil {
			d := math.Round((*ulMed-*idleMed)*100) / 100
			res.UpDeltaMs = &d
		}
	}
	return nil
}

// --- 4-Phase Bufferbloat Test ---

func (m *Manager) runBufferbloat(ctx context.Context, cfg model.SpeedtestConfig, maxBytes int64, res *model.SpeedtestResult) error {
	if cfg.DownloadURL == "" {
		return errors.New("Bufferbloat 测试需要配置有效的 HTTP 下载测速 URL")
	}
	if u, err := url.Parse(cfg.DownloadURL); err == nil {
		res.ServerName = u.Host
	}
	res.Provider = "http"

	// 1. Idle baseline RTT (2.5s)
	idleSampler := startRTTSampler(cfg.ProbeTargetAddress)
	select {
	case <-time.After(2500 * time.Millisecond):
	case <-ctx.Done():
		idleSampler.Stop()
		return ctx.Err()
	}
	idleMed, idleJit, idleLoss := idleSampler.Stop()
	res.IdleRTTMs = idleMed
	res.JitterMs = idleJit
	res.LossPct = idleLoss

	phaseDur := time.Duration(min(max(cfg.DurationSec, 4), 8)) * time.Second

	// 2. Download saturation RTT
	dlSampler := startRTTSampler(cfg.ProbeTargetAddress)
	dlMbps, dlBytes, dlErr := runHTTPDownload(ctx, cfg.DownloadURL, cfg.Concurrency, phaseDur, maxBytes/3)
	dlMed, _, dlLoss := dlSampler.Stop()
	res.BytesUsed += dlBytes
	res.DownloadMbps = dlMbps
	res.DownLoadedRTTMs = dlMed
	if dlLoss > res.LossPct {
		res.LossPct = dlLoss
	}
	if dlErr != nil && dlBytes == 0 {
		return fmt.Errorf("Bufferbloat 下载满载阶段失败: %w", dlErr)
	}

	// 3. Upload saturation RTT
	var ulMed *float64
	if cfg.UploadURL != "" {
		ulSampler := startRTTSampler(cfg.ProbeTargetAddress)
		ulMbps, ulBytes, _ := runHTTPUpload(ctx, cfg.UploadURL, min(cfg.Concurrency, 4), phaseDur, maxBytes/3)
		uMed, _, uLoss := ulSampler.Stop()
		res.BytesUsed += ulBytes
		res.UploadMbps = ulMbps
		res.UpLoadedRTTMs = uMed
		ulMed = uMed
		if uLoss > res.LossPct {
			res.LossPct = uLoss
		}
	}

	// 4. Simultaneous Bidirectional saturation RTT (Download + Upload at the same time)
	bidiSampler := startRTTSampler(cfg.ProbeTargetAddress)
	bidiDur := min(phaseDur, 6*time.Second)
	var bwg sync.WaitGroup
	var bidiBytes atomic.Int64
	bwg.Add(1)
	go func() {
		defer bwg.Done()
		_, b, _ := runHTTPDownload(ctx, cfg.DownloadURL, max(cfg.Concurrency/2, 2), bidiDur, maxBytes/6)
		bidiBytes.Add(b)
	}()
	if cfg.UploadURL != "" {
		bwg.Add(1)
		go func() {
			defer bwg.Done()
			_, b, _ := runHTTPUpload(ctx, cfg.UploadURL, max(cfg.Concurrency/2, 2), bidiDur, maxBytes/6)
			bidiBytes.Add(b)
		}()
	}
	bwg.Wait()
	bidiMed, _, bidiLoss := bidiSampler.Stop()
	res.BytesUsed += bidiBytes.Load()
	res.BidiLoadedRTTMs = bidiMed
	if bidiLoss > res.LossPct {
		res.LossPct = bidiLoss
	}

	// Compute deltas over idle baseline
	worstDelta := 0.0
	hasDelta := false
	if idleMed != nil {
		if dlMed != nil {
			d := math.Round(math.Max(0, *dlMed-*idleMed)*100) / 100
			res.DownDeltaMs = &d
			if d > worstDelta || !hasDelta {
				worstDelta = d
				hasDelta = true
			}
		}
		if ulMed != nil {
			d := math.Round(math.Max(0, *ulMed-*idleMed)*100) / 100
			res.UpDeltaMs = &d
			if d > worstDelta || !hasDelta {
				worstDelta = d
				hasDelta = true
			}
		}
		if bidiMed != nil {
			d := math.Round(math.Max(0, *bidiMed-*idleMed)*100) / 100
			res.BidiDeltaMs = &d
			if d > worstDelta || !hasDelta {
				worstDelta = d
				hasDelta = true
			}
		}
	}

	if hasDelta {
		res.BufferbloatGrade = GradeBufferbloat(worstDelta, cfg.BufferbloatGrades)
		res.GradeStandardNote = fmt.Sprintf(
			"本系统评价标准（可配置）：A+ <%.0fms / A <%.0fms / B <%.0fms / C <%.0fms / D <%.0fms / F ≥%.0fms（按满载相对空闲最大延迟增量 %.1fms 判定）",
			cfg.BufferbloatGrades.APlusMaxMs, cfg.BufferbloatGrades.AMaxMs, cfg.BufferbloatGrades.BMaxMs,
			cfg.BufferbloatGrades.CMaxMs, cfg.BufferbloatGrades.DMaxMs, cfg.BufferbloatGrades.DMaxMs, worstDelta,
		)
		res.SQMRecommendation = BuildSQMRecommendation(res.BufferbloatGrade, res.DownDeltaMs, res.UpDeltaMs, res.BidiDeltaMs, cfg.ContractDownMbps, cfg.ContractUpMbps)
	} else {
		res.BufferbloatGrade = ""
		res.GradeStandardNote = "空闲或满载 RTT 样本不足，无法评定 Bufferbloat 等级"
		res.SQMRecommendation = "请确认延迟基准探测目标可达后重新执行 Bufferbloat 测试。"
	}
	return nil
}

// GradeBufferbloat evaluates loaded RTT delta (ms) against configurable HomeNet thresholds.
func GradeBufferbloat(deltaMs float64, g model.BufferbloatGrades) string {
	if g.APlusMaxMs <= 0 {
		g = model.DefaultBufferbloatGrades()
	}
	switch {
	case deltaMs < g.APlusMaxMs:
		return "A+"
	case deltaMs < g.AMaxMs:
		return "A"
	case deltaMs < g.BMaxMs:
		return "B"
	case deltaMs < g.CMaxMs:
		return "C"
	case deltaMs < g.DMaxMs:
		return "D"
	default:
		return "F"
	}
}

func BuildSQMRecommendation(grade string, downD, upD, bidiD *float64, contractDown, contractUp float64) string {
	downShape := math.Round(contractDown * 0.90)
	upShape := math.Round(contractUp * 0.85)
	switch grade {
	case "A+", "A":
		return fmt.Sprintf("当前满载延迟增量控制极佳（评级 %s），无需额外启用 SQM 限速；如追求极致低抖动游戏体验，可在软路由保留现有队列策略。", grade)
	case "B":
		return fmt.Sprintf("存在轻度缓冲膨胀（评级 B）。若日常在线会议或游戏在下载/上传期间偶发波动，可考虑在 OpenWrt/软路由 WAN 口启用 SQM（推荐 CAKE 或 FQ-CoDel，建议整形速率：下行 %.0f Mbps / 上行 %.0f Mbps）。", downShape, upShape)
	default:
		dir := "双向"
		if upD != nil && (downD == nil || *upD > *downD*1.5) {
			dir = "上行方向尤为明显"
		} else if downD != nil && (upD == nil || *downD > *upD*1.5) {
			dir = "下行方向尤为明显"
		}
		return fmt.Sprintf("检测到明显 Bufferbloat 缓冲膨胀（评级 %s，%s）。强烈建议在家庭主路由/OpenWrt 上启用 SQM 智能队列管理（优先 CAKE + piece_of_cake.qos，其次 FQ-CoDel + simple.qos），并将 WAN 整形带宽设为签约速率的 85%%~90%%（参考：下行 %.0f Mbps / 上行 %.0f Mbps，PPPoE 建议勾选链路层开销 44 字节）。", grade, dir, downShape, upShape)
	}
}

func runHTTPDownload(ctx context.Context, rawURL string, concurrency int, dur time.Duration, maxBytes int64) (mbps float64, totalBytes int64, err error) {
	runCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConnsPerHost: concurrency,
			DisableCompression:  true,
		},
	}
	var bytesCounter atomic.Int64
	var firstErr error
	var errMu sync.Mutex
	start := time.Now()

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 32*1024)
			for runCtx.Err() == nil {
				if maxBytes > 0 && bytesCounter.Load() >= maxBytes {
					return
				}
				req, reqErr := http.NewRequestWithContext(runCtx, http.MethodGet, rawURL, nil)
				if reqErr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = reqErr
					}
					errMu.Unlock()
					return
				}
				req.Header.Set("User-Agent", "HomeNet-Monitor-Speedtest/0.3")
				resp, doErr := client.Do(req)
				if doErr != nil {
					if runCtx.Err() == nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = doErr
						}
						errMu.Unlock()
					}
					return
				}
				if resp.StatusCode >= 400 {
					_ = resp.Body.Close()
					errMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("HTTP %d", resp.StatusCode)
					}
					errMu.Unlock()
					return
				}
				for runCtx.Err() == nil {
					n, rErr := resp.Body.Read(buf)
					if n > 0 {
						cur := bytesCounter.Add(int64(n))
						if maxBytes > 0 && cur >= maxBytes {
							break
						}
					}
					if rErr != nil {
						break
					}
				}
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	totalBytes = bytesCounter.Load()
	if elapsed > 0 && totalBytes > 0 {
		mbps = math.Round((float64(totalBytes)*8/(elapsed*1e6))*100) / 100
	}
	return mbps, totalBytes, firstErr
}

func runHTTPUpload(ctx context.Context, rawURL string, concurrency int, dur time.Duration, maxBytes int64) (mbps float64, totalBytes int64, err error) {
	runCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConnsPerHost: concurrency,
			DisableCompression:  true,
		},
	}
	// Deterministic zero-filled upload chunk (never allocates huge buffers)
	chunk := make([]byte, 512*1024)
	var bytesCounter atomic.Int64
	var firstErr error
	var errMu sync.Mutex
	start := time.Now()

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for runCtx.Err() == nil {
				if maxBytes > 0 && bytesCounter.Load() >= maxBytes {
					return
				}
				req, reqErr := http.NewRequestWithContext(runCtx, http.MethodPost, rawURL, bytes.NewReader(chunk))
				if reqErr != nil {
					return
				}
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set("User-Agent", "HomeNet-Monitor-Speedtest/0.3")
				resp, doErr := client.Do(req)
				if doErr != nil {
					if runCtx.Err() == nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = doErr
						}
						errMu.Unlock()
					}
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode < 400 {
					bytesCounter.Add(int64(len(chunk)))
				} else {
					errMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("HTTP %d", resp.StatusCode)
					}
					errMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	totalBytes = bytesCounter.Load()
	if elapsed > 0 && totalBytes > 0 {
		mbps = math.Round((float64(totalBytes)*8/(elapsed*1e6))*100) / 100
	}
	return mbps, totalBytes, firstErr
}

// --- External Speedtest CLI Adapter (Strictly parameterized, zero shell) ---

func isOoklaVersionOutput(out string) bool {
	low := strings.ToLower(out)
	if strings.Contains(low, "speedtest-cli") || strings.Contains(low, "python") {
		return false
	}
	return strings.Contains(low, "ookla")
}

func extractOoklaResultJSON(out []byte) []byte {
	lines := strings.Split(string(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(lines[i])
		if strings.HasPrefix(ln, "{") && strings.Contains(ln, `"download"`) {
			return []byte(ln)
		}
	}
	return bytes.TrimSpace(out)
}

func writableHomeEnv() []string {
	env := os.Environ()
	homeDir := strings.TrimSpace(os.Getenv("HOMENET_DATA_DIR"))
	if homeDir == "" {
		homeDir = os.TempDir()
	}
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "HOME=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "HOME="+homeDir)
	return out
}

func (m *Manager) runSpeedtestCLI(ctx context.Context, cfg model.SpeedtestConfig, res *model.SpeedtestResult) error {
	bin, err := exec.LookPath("speedtest")
	if err != nil {
		bin, err = exec.LookPath("speedtest-cli")
		if err != nil {
			return errors.New("未检测到 speedtest 或 speedtest-cli 二进制文件。请先安装官方 Speedtest CLI 或切换为内置 HTTP 测速")
		}
	}

	// Probe --version to accurately distinguish official Ookla CLI from Python speedtest-cli
	// (many Linux distros including Alpine install Python speedtest-cli at both /usr/bin/speedtest and /usr/bin/speedtest-cli).
	verCtx, verCancel := context.WithTimeout(ctx, 3*time.Second)
	verOut, _ := exec.CommandContext(verCtx, bin, "--version").CombinedOutput()
	verCancel()
	isOokla := isOoklaVersionOutput(string(verOut))

	var args []string
	if isOokla {
		args = []string{"--format=json", "--accept-license", "--accept-gdpr"}
		if cfg.SpeedtestServerID != "" && validServerIDRe.MatchString(cfg.SpeedtestServerID) {
			args = append(args, "--server-id="+cfg.SpeedtestServerID)
		}
	} else {
		args = []string{"--json", "--secure"}
		if cfg.SpeedtestServerID != "" && validServerIDRe.MatchString(cfg.SpeedtestServerID) {
			args = append(args, "--server", cfg.SpeedtestServerID)
		}
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = writableHomeEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		errDetail := strings.TrimSpace(stderr.String())
		if errDetail != "" {
			return fmt.Errorf("Speedtest CLI 执行失败: %s", errDetail)
		}
		return fmt.Errorf("Speedtest CLI 执行失败: %w", err)
	}
	out = bytes.TrimSpace(out)
	if len(out) == 0 {
		errDetail := strings.TrimSpace(stderr.String())
		if errDetail != "" {
			return fmt.Errorf("Speedtest CLI 未返回数据: %s", errDetail)
		}
		return errors.New("Speedtest CLI 返回空结果，请稍后重试或切换为内置 HTTP 测速")
	}

	if isOokla {
		var ookla struct {
			Ping struct {
				Latency float64 `json:"latency"`
				Jitter  float64 `json:"jitter"`
			} `json:"ping"`
			Download struct {
				Bandwidth int64 `json:"bandwidth"` // bytes/sec
				Bytes     int64 `json:"bytes"`
				Latency   struct {
					IQM float64 `json:"iqm"`
				} `json:"latency"`
			} `json:"download"`
			Upload struct {
				Bandwidth int64 `json:"bandwidth"` // bytes/sec
				Bytes     int64 `json:"bytes"`
				Latency   struct {
					IQM float64 `json:"iqm"`
				} `json:"latency"`
			} `json:"upload"`
			PacketLoss float64 `json:"packetLoss"`
			Server     struct {
				Name     string `json:"name"`
				Location string `json:"location"`
			} `json:"server"`
		}
		if err := json.Unmarshal(extractOoklaResultJSON(out), &ookla); err != nil {
			return fmt.Errorf("解析 Ookla JSON 失败: %w", err)
		}
		res.DownloadMbps = math.Round(float64(ookla.Download.Bandwidth)*8/1e6*100) / 100
		res.UploadMbps = math.Round(float64(ookla.Upload.Bandwidth)*8/1e6*100) / 100
		res.BytesUsed = ookla.Download.Bytes + ookla.Upload.Bytes
		res.LossPct = math.Round(ookla.PacketLoss*100) / 100
		lat := math.Round(ookla.Ping.Latency*100) / 100
		jit := math.Round(ookla.Ping.Jitter*100) / 100
		res.IdleRTTMs = &lat
		res.JitterMs = &jit
		if ookla.Download.Latency.IQM > 0 {
			v := math.Round(ookla.Download.Latency.IQM*100) / 100
			res.DownLoadedRTTMs = &v
		}
		if ookla.Upload.Latency.IQM > 0 {
			v := math.Round(ookla.Upload.Latency.IQM*100) / 100
			res.UpLoadedRTTMs = &v
		}
		res.ServerName = strings.TrimSpace(ookla.Server.Name + " " + ookla.Server.Location)
		return nil
	}

	var pyCli struct {
		Download      float64 `json:"download"` // bits/sec
		Upload        float64 `json:"upload"`   // bits/sec
		Ping          float64 `json:"ping"`
		BytesSent     int64   `json:"bytes_sent"`
		BytesReceived int64   `json:"bytes_received"`
		Server        struct {
			Sponsor string `json:"sponsor"`
			Name    string `json:"name"`
		} `json:"server"`
	}
	if err := json.Unmarshal(out, &pyCli); err != nil {
		return fmt.Errorf("解析 speedtest-cli JSON 失败: %w", err)
	}
	res.DownloadMbps = math.Round(pyCli.Download/1e6*100) / 100
	res.UploadMbps = math.Round(pyCli.Upload/1e6*100) / 100
	res.BytesUsed = pyCli.BytesSent + pyCli.BytesReceived
	lat := math.Round(pyCli.Ping*100) / 100
	res.IdleRTTMs = &lat
	res.ServerName = strings.TrimSpace(pyCli.Server.Sponsor + " " + pyCli.Server.Name)
	return nil
}

// --- External iperf3 Adapter (Strictly parameterized, zero shell) ---

func (m *Manager) runIperf3(ctx context.Context, cfg model.SpeedtestConfig, res *model.SpeedtestResult) error {
	bin, err := exec.LookPath("iperf3")
	if err != nil {
		return errors.New("未检测到 iperf3 命令。请安装 iperf3 或切换为内置 HTTP 测速")
	}
	if cfg.IperfHost == "" || !validHostRe.MatchString(cfg.IperfHost) {
		return errors.New("请先配置合法的 iperf3 服务器地址")
	}
	res.ServerName = fmt.Sprintf("%s:%d", cfg.IperfHost, cfg.IperfPort)

	runOne := func(reverse bool) (mbps float64, bytesCount int64, err error) {
		args := []string{
			"-c", cfg.IperfHost,
			"-p", strconv.Itoa(cfg.IperfPort),
			"-P", strconv.Itoa(cfg.Concurrency),
			"-t", strconv.Itoa(min(cfg.DurationSec, 10)),
			"-J",
		}
		if reverse {
			args = append(args, "-R")
		}
		out, err := exec.CommandContext(ctx, bin, args...).Output()
		if err != nil {
			return 0, 0, err
		}
		var parsed struct {
			End struct {
				SumReceived struct {
					BitsPerSecond float64 `json:"bits_per_second"`
					Bytes         int64   `json:"bytes"`
				} `json:"sum_received"`
				SumSent struct {
					BitsPerSecond float64 `json:"bits_per_second"`
					Bytes         int64   `json:"bytes"`
				} `json:"sum_sent"`
			} `json:"end"`
		}
		if err := json.Unmarshal(out, &parsed); err != nil {
			return 0, 0, err
		}
		bps := parsed.End.SumReceived.BitsPerSecond
		bc := parsed.End.SumReceived.Bytes
		if bps == 0 {
			bps = parsed.End.SumSent.BitsPerSecond
			bc = parsed.End.SumSent.Bytes
		}
		return math.Round(bps/1e6*100) / 100, bc, nil
	}

	dlMbps, dlB, err := runOne(true)
	if err != nil {
		return fmt.Errorf("iperf3 下载测速失败: %w", err)
	}
	res.DownloadMbps = dlMbps
	res.BytesUsed += dlB

	ulMbps, ulB, err := runOne(false)
	if err == nil {
		res.UploadMbps = ulMbps
		res.BytesUsed += ulB
	}
	return nil
}

// MorningVsEveningComparison aggregates morning peak vs evening peak speedtest stats.
func MorningVsEveningComparison(results []model.SpeedtestResult) map[string]any {
	agg := func(tag string) map[string]any {
		var dSum, uSum, rttSum float64
		var count, rttCount int
		for _, r := range results {
			if r.PeriodTag != tag || r.ErrorMsg != "" || r.DeferredReason != "" || r.DownloadMbps <= 0 {
				continue
			}
			dSum += r.DownloadMbps
			uSum += r.UploadMbps
			count++
			if r.IdleRTTMs != nil {
				rttSum += *r.IdleRTTMs
				rttCount++
			}
		}
		if count == 0 {
			return map[string]any{"count": 0, "avg_down_mbps": nil, "avg_up_mbps": nil, "avg_idle_rtt_ms": nil}
		}
		var avgRTT any
		if rttCount > 0 {
			avgRTT = math.Round((rttSum/float64(rttCount))*100) / 100
		}
		return map[string]any{
			"count":           count,
			"avg_down_mbps":   math.Round((dSum/float64(count))*100) / 100,
			"avg_up_mbps":     math.Round((uSum/float64(count))*100) / 100,
			"avg_idle_rtt_ms": avgRTT,
		}
	}
	return map[string]any{
		"morning_peak": agg("morning_peak"),
		"evening_peak": agg("evening_peak"),
		"daytime":      agg("daytime"),
	}
}
