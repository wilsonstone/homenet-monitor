package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"homenet-monitor/internal/crypto"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store"
)

const SettingKeyHeartbeat = "external_heartbeat"

// DefaultAlertRules defines the configurable initial alert rule set required by Section 9.
func DefaultAlertRules() []model.AlertRule {
	return []model.AlertRule{
		{
			RuleKey: "incident_critical", Name: "严重故障告警（WAN/网关中断）",
			Description: "当检测到 L2 家庭网关或 L3 宽带 WAN 出口中断事件时立即告警",
			Severity:    "critical", Enabled: true, ThresholdValue: 3, CooldownSec: 300, NotifyOnRecovery: true,
		},
		{
			RuleKey: "consecutive_full_loss", Name: "连续 3 周期完全丢包",
			Description: "任意启用目标连续 N 个周期 100% 丢包触发事件通知",
			Severity:    "warning", Enabled: true, ThresholdValue: 3, CooldownSec: 300, NotifyOnRecovery: true,
		},
		{
			RuleKey: "loss_5m_high", Name: "最近 5 分钟丢包率超过阈值",
			Description: "最近 5 分钟综合丢包率超过阈值（默认 2%）",
			Severity:    "warning", Enabled: true, ThresholdValue: 2.0, CooldownSec: 600, NotifyOnRecovery: true,
		},
		{
			RuleKey: "latency_baseline_surge", Name: "最近 5 分钟延迟显著超过基线",
			Description: "最近 5 分钟平均延迟超过历史基线 2 倍且绝对增幅超过 30ms",
			Severity:    "warning", Enabled: true, ThresholdValue: 2.0, ThresholdExtra: 30.0, CooldownSec: 600, NotifyOnRecovery: true,
		},
		{
			RuleKey: "jitter_high", Name: "网络抖动持续偏高",
			Description: "平均抖动持续超过 30ms",
			Severity:    "warning", Enabled: true, ThresholdValue: 30.0, CooldownSec: 600, NotifyOnRecovery: true,
		},
		{
			RuleKey: "dns_multi_fail", Name: "多个 DNS 查询连续失败",
			Description: "多个 DNS 目标同时连续解析失败",
			Severity:    "warning", Enabled: true, ThresholdValue: 2, CooldownSec: 300, NotifyOnRecovery: true,
		},
		{
			RuleKey: "route_changed", Name: "路由发生显著变化",
			Description: "MTR 检测到核心目标路径或 ASN 显著变化",
			Severity:    "info", Enabled: true, ThresholdValue: 1, CooldownSec: 900, NotifyOnRecovery: false,
		},
		{
			RuleKey: "public_ip_change", Name: "公网 IP 地址变化",
			Description: "检测到家庭宽带公网 IPv4 或 IPv6 地址发生变更",
			Severity:    "info", Enabled: true, ThresholdValue: 1, CooldownSec: 300, NotifyOnRecovery: false,
		},
		{
			RuleKey: "speedtest_below_80", Name: "宽带测速低于签约带宽 80%",
			Description: "下载或上传实测速率低于签约带宽的阈值百分比（默认 80%）",
			Severity:    "warning", Enabled: true, ThresholdValue: 80.0, CooldownSec: 1800, NotifyOnRecovery: false,
		},
		{
			RuleKey: "wan_down", Name: "路由器 WAN 接口 Down",
			Description: "SNMP 监测到路由器 WAN 接口运行状态变为 Down",
			Severity:    "critical", Enabled: true, ThresholdValue: 1, CooldownSec: 300, NotifyOnRecovery: true,
		},
		{
			RuleKey: "probe_self_anomaly", Name: "探针自身资源/调度异常",
			Description: "探针进程 CPU 超过阈值(%)、调度延迟 >500ms 或本机网卡错包突增时触发（同时降低其他诊断置信度）",
			Severity:    "warning", Enabled: true, ThresholdValue: 85.0, ThresholdExtra: 500.0, CooldownSec: 600, NotifyOnRecovery: true,
		},
	}
}

// Manager coordinates alert rule evaluation, suppression/maintenance windows,
// AES-256-GCM secret storage, multi-channel dispatch, offline queue replay, and external heartbeats.
type Manager struct {
	st          store.Store
	box         *crypto.Box
	onWebAlert  func(d model.AlertDelivery)
	mu          sync.Mutex
	cooldownMap map[string]time.Time
	hb          model.HeartbeatConfig
	stopCh      chan struct{}
	stopOnce    sync.Once
	wg          sync.WaitGroup
}

func NewManager(st store.Store, box *crypto.Box, onWebAlert func(d model.AlertDelivery)) *Manager {
	m := &Manager{
		st:          st,
		box:         box,
		onWebAlert:  onWebAlert,
		cooldownMap: make(map[string]time.Time),
		hb:          model.HeartbeatConfig{Enabled: false, IntervalSec: 60},
		stopCh:      make(chan struct{}),
	}
	m.seedDefaultRules(context.Background())
	m.loadHeartbeat(context.Background())
	return m
}

func (m *Manager) seedDefaultRules(ctx context.Context) {
	existing, err := m.st.ListAlertRules(ctx)
	if err != nil {
		return
	}
	seen := make(map[string]bool, len(existing))
	for _, r := range existing {
		seen[r.RuleKey] = true
	}
	for _, r := range DefaultAlertRules() {
		if !seen[r.RuleKey] {
			_ = m.st.UpsertAlertRule(ctx, &r)
		}
	}
}

func (m *Manager) loadHeartbeat(ctx context.Context) {
	raw, _, ok, err := m.st.GetSetting(ctx, SettingKeyHeartbeat)
	if err != nil || !ok || raw == "" {
		return
	}
	dec, err := m.box.Decrypt(raw)
	if err != nil {
		return
	}
	var hb model.HeartbeatConfig
	if json.Unmarshal([]byte(dec), &hb) == nil {
		if hb.IntervalSec < 15 {
			hb.IntervalSec = 60
		}
		m.mu.Lock()
		m.hb = hb
		m.mu.Unlock()
	}
}

func (m *Manager) GetHeartbeatMasked() model.HeartbeatConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.hb
	if cp.URL != "" {
		cp.URL = maskURL(cp.URL)
	}
	return cp
}

func (m *Manager) SaveHeartbeat(ctx context.Context, cfg model.HeartbeatConfig) error {
	if cfg.IntervalSec < 15 {
		cfg.IntervalSec = 60
	}
	m.mu.Lock()
	// Keep existing secret URL if masked placeholder was sent back
	if cfg.URL == "" || strings.Contains(cfg.URL, "***") {
		cfg.URL = m.hb.URL
	}
	m.mu.Unlock()

	if cfg.Enabled && cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("外部心跳 URL 必须为合法的 http:// 或 https:// 地址")
		}
	}
	raw, _ := json.Marshal(cfg)
	enc, err := m.box.Encrypt(string(raw))
	if err != nil {
		return err
	}
	if err := m.st.SetSetting(ctx, SettingKeyHeartbeat, enc, true); err != nil {
		return err
	}
	m.mu.Lock()
	m.hb = cfg
	m.mu.Unlock()
	return nil
}

func (m *Manager) Start() {
	m.wg.Add(1)
	go m.workerLoop()
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.wg.Wait()
	})
}

func (m *Manager) workerLoop() {
	defer m.wg.Done()
	retryTicker := time.NewTicker(30 * time.Second)
	hbTicker := time.NewTicker(15 * time.Second)
	defer retryTicker.Stop()
	defer hbTicker.Stop()

	for {
		select {
		case <-retryTicker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			m.ReplayPending(ctx)
			cancel()
		case <-hbTicker.C:
			m.maybeSendHeartbeat()
		case <-m.stopCh:
			return
		}
	}
}

func (m *Manager) maybeSendHeartbeat() {
	m.mu.Lock()
	hb := m.hb
	m.mu.Unlock()
	if !hb.Enabled || hb.URL == "" {
		return
	}
	now := time.Now().UnixMilli()
	if now-hb.LastSentAt < int64(hb.IntervalSec)*1000 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hb.URL, nil)
	if err != nil {
		return
	}
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 6 * time.Second}).Do(req)
	status := "ok"
	if err != nil {
		status = "error: " + err.Error()
	} else {
		_ = resp.Body.Close()
		status = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	m.mu.Lock()
	m.hb.LastSentAt = now
	m.hb.LastStatus = status
	m.mu.Unlock()
}

// --- Channel CRUD with transparent AES-256-GCM encryption for secret fields ---

func (m *Manager) ListChannelsMasked(ctx context.Context) ([]model.AlertChannel, error) {
	list, err := m.st.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		masked := make(map[string]string, len(list[i].Config))
		for k, v := range list[i].Config {
			if IsSecretConfigKey(k) && v != "" {
				masked[k] = "******"
			} else {
				masked[k] = v
			}
		}
		list[i].Config = masked
	}
	return list, nil
}

func (m *Manager) decryptChannel(ch model.AlertChannel) model.AlertChannel {
	dec := make(map[string]string, len(ch.Config))
	for k, v := range ch.Config {
		if IsSecretConfigKey(k) && v != "" {
			if pt, err := m.box.Decrypt(v); err == nil {
				dec[k] = pt
				continue
			}
		}
		dec[k] = v
	}
	ch.Config = dec
	return ch
}

func (m *Manager) SaveChannel(ctx context.Context, ch *model.AlertChannel) error {
	ch.Name = strings.TrimSpace(ch.Name)
	ch.ChannelType = strings.ToLower(strings.TrimSpace(ch.ChannelType))
	if ch.Name == "" {
		return errors.New("通知渠道名称不能为空")
	}
	switch ch.ChannelType {
	case "telegram", "wecom", "serverchan", "bark", "email", "webhook":
	default:
		return errors.New("不支持的通知渠道类型")
	}

	var existingCfg map[string]string
	if ch.ID > 0 {
		if old, err := m.st.GetAlertChannel(ctx, ch.ID); err == nil && old != nil {
			existingCfg = old.Config
		}
	}

	encCfg := make(map[string]string, len(ch.Config))
	for k, v := range ch.Config {
		v = strings.TrimSpace(v)
		if IsSecretConfigKey(k) {
			if v == "******" && existingCfg != nil {
				encCfg[k] = existingCfg[k]
				continue
			}
			if v != "" {
				enc, err := m.box.Encrypt(v)
				if err != nil {
					return err
				}
				encCfg[k] = enc
				continue
			}
		}
		encCfg[k] = v
	}
	ch.Config = encCfg

	if ch.ID > 0 {
		return m.st.UpdateAlertChannel(ctx, ch)
	}
	return m.st.CreateAlertChannel(ctx, ch)
}

func (m *Manager) TestChannel(ctx context.Context, id int64) error {
	ch, err := m.st.GetAlertChannel(ctx, id)
	if err != nil || ch == nil {
		return errors.New("通知渠道不存在")
	}
	dec := m.decryptChannel(*ch)
	d := model.AlertDelivery{
		EventCode:   "TEST-" + time.Now().Format("150405"),
		RuleKey:     "manual_test",
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		ChannelType: ch.ChannelType,
		Severity:    "info",
		Title:       "HomeNet Monitor 告警通道测试",
		Message:     fmt.Sprintf("这是一条来自 HomeNet Monitor 的真实通道测试消息（发送时间：%s）。", time.Now().Format("2006-01-02 15:04:05")),
		TriggeredAt: time.Now().UnixMilli(),
	}
	if err := SendToChannel(ctx, dec, d); err != nil {
		d.Status = "failed"
		d.LastError = err.Error()
		_ = m.st.InsertAlertDelivery(ctx, &d)
		return err
	}
	nowMs := time.Now().UnixMilli()
	d.Status = "sent"
	d.DeliveredAt = &nowMs
	_ = m.st.InsertAlertDelivery(ctx, &d)
	return nil
}

// NotifyIncident routes an opened or resolved incident through alert rules & channels.
// Failed external deliveries are queued in SQLite for automatic replay after broadband recovery.
func (m *Manager) NotifyIncident(ctx context.Context, eventType string, inc model.Incident) {
	isRecovery := eventType == "incident_resolved"
	ruleKey := ruleKeyForIncident(inc)

	rules, _ := m.st.ListAlertRules(ctx)
	var matched *model.AlertRule
	for i := range rules {
		if rules[i].RuleKey == ruleKey {
			matched = &rules[i]
			break
		}
	}

	now := time.Now()
	nowMs := now.UnixMilli()
	if matched != nil {
		if !matched.Enabled {
			return
		}
		if isRecovery && !matched.NotifyOnRecovery {
			return
		}
		if matched.SilencedUntil > nowMs {
			m.recordSuppressed(ctx, inc, ruleKey, isRecovery, "告警规则处于静默期")
			return
		}
		if inMaintenanceWindow(now, matched.MaintWindowStart, matched.MaintWindowEnd) {
			m.recordSuppressed(ctx, inc, ruleKey, isRecovery, "处于维护时间窗口")
			return
		}
		if !isRecovery && matched.CooldownSec > 0 {
			cdKey := ruleKey + ":" + inc.FaultType
			m.mu.Lock()
			last, ok := m.cooldownMap[cdKey]
			if ok && time.Since(last) < time.Duration(matched.CooldownSec)*time.Second {
				m.mu.Unlock()
				return
			}
			m.cooldownMap[cdKey] = now
			m.mu.Unlock()
		}
	}

	title := inc.Title
	if isRecovery {
		title = "[已恢复] " + inc.Title
	}
	msg := fmt.Sprintf("事件编号: %s\n疑似层级: %s (置信度 %d%%)\n影响范围: %s\n摘要: %s",
		inc.EventCode, inc.LikelyLayer, inc.Confidence, inc.Scope, inc.Summary)
	if isRecovery {
		msg += fmt.Sprintf("\n持续时长: %d 秒", inc.DurationSec)
	}

	m.Dispatch(ctx, inc.EventCode, ruleKey, inc.Severity, title, msg, isRecovery)

	// When a broadband/gateway outage resolves, immediately replay any offline-queued alerts!
	if isRecovery && (inc.FaultType == "wan_or_isp" || inc.FaultType == "local_network") {
		go func() {
			rCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			m.ReplayPending(rCtx)
		}()
	}
}

// NotifyRuleEvent evaluates rule enablement/silence/maintenance/cooldown for non-incident alerts
// (e.g. public_ip_change, speedtest_below_80, wan_down) and dispatches across configured channels.
func (m *Manager) NotifyRuleEvent(ctx context.Context, ruleKey, eventCode, severity, title, message string, isRecovery bool) {
	rules, _ := m.st.ListAlertRules(ctx)
	var matched *model.AlertRule
	for i := range rules {
		if rules[i].RuleKey == ruleKey {
			matched = &rules[i]
			break
		}
	}
	now := time.Now()
	nowMs := now.UnixMilli()
	if matched != nil {
		if !matched.Enabled {
			return
		}
		if isRecovery && !matched.NotifyOnRecovery {
			return
		}
		if matched.SilencedUntil > nowMs {
			return
		}
		if inMaintenanceWindow(now, matched.MaintWindowStart, matched.MaintWindowEnd) {
			return
		}
		if !isRecovery && matched.CooldownSec > 0 {
			m.mu.Lock()
			last, ok := m.cooldownMap[ruleKey]
			if ok && time.Since(last) < time.Duration(matched.CooldownSec)*time.Second {
				m.mu.Unlock()
				return
			}
			m.cooldownMap[ruleKey] = now
			m.mu.Unlock()
		}
	}
	m.Dispatch(ctx, eventCode, ruleKey, severity, title, message, isRecovery)
}

// Dispatch sends an alert to Web SSE and all enabled external channels (queuing failures for replay).
func (m *Manager) Dispatch(ctx context.Context, eventCode, ruleKey, severity, title, message string, isRecovery bool) {
	nowMs := time.Now().UnixMilli()

	// Always record & emit Web alert
	webD := model.AlertDelivery{
		EventCode:   eventCode,
		RuleKey:     ruleKey,
		ChannelID:   0,
		ChannelName: "Web 页面告警",
		ChannelType: "web",
		Severity:    severity,
		Title:       title,
		Message:     message,
		IsRecovery:  isRecovery,
		Status:      "sent",
		TriggeredAt: nowMs,
		DeliveredAt: &nowMs,
	}
	_ = m.st.InsertAlertDelivery(ctx, &webD)
	if m.onWebAlert != nil {
		m.onWebAlert(webD)
	}

	channels, err := m.st.ListAlertChannels(ctx)
	if err != nil {
		return
	}
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		dec := m.decryptChannel(ch)
		d := model.AlertDelivery{
			EventCode:   eventCode,
			RuleKey:     ruleKey,
			ChannelID:   ch.ID,
			ChannelName: ch.Name,
			ChannelType: ch.ChannelType,
			Severity:    severity,
			Title:       title,
			Message:     message,
			IsRecovery:  isRecovery,
			TriggeredAt: nowMs,
		}
		if err := SendToChannel(ctx, dec, d); err != nil {
			// Offline / transient network failure -> persist to retry queue for post-recovery replay!
			d.Status = "pending_retry"
			d.RetryCount = 1
			d.NextRetryAt = nowMs + 60_000
			d.LastError = err.Error()
			_ = m.st.InsertAlertDelivery(ctx, &d)
			slog.Warn("alert delivery queued for offline replay", "channel", ch.Name, "err", err)
		} else {
			doneAt := time.Now().UnixMilli()
			d.Status = "sent"
			d.DeliveredAt = &doneAt
			_ = m.st.InsertAlertDelivery(ctx, &d)
		}
	}
}

// ReplayPending retries all offline-queued alert deliveries whose next_retry_at has elapsed.
func (m *Manager) ReplayPending(ctx context.Context) int {
	nowMs := time.Now().UnixMilli()
	pending, err := m.st.ListPendingRetryDeliveries(ctx, nowMs, 30)
	if err != nil || len(pending) == 0 {
		return 0
	}
	replayed := 0
	for _, d := range pending {
		ch, err := m.st.GetAlertChannel(ctx, d.ChannelID)
		if err != nil || ch == nil || !ch.Enabled {
			d.Status = "failed"
			d.LastError = "通道已删除或已停用"
			_ = m.st.UpdateAlertDelivery(ctx, &d)
			continue
		}
		dec := m.decryptChannel(*ch)
		d.IsReplayed = true
		if err := SendToChannel(ctx, dec, d); err != nil {
			d.RetryCount++
			d.LastError = err.Error()
			if d.RetryCount >= 20 {
				d.Status = "failed"
			} else {
				// Exponential backoff capped at 10 minutes
				backoffSec := min(60*d.RetryCount, 600)
				d.NextRetryAt = time.Now().UnixMilli() + int64(backoffSec)*1000
			}
			_ = m.st.UpdateAlertDelivery(ctx, &d)
		} else {
			doneAt := time.Now().UnixMilli()
			d.Status = "sent"
			d.DeliveredAt = &doneAt
			d.LastError = ""
			_ = m.st.UpdateAlertDelivery(ctx, &d)
			replayed++
		}
	}
	if replayed > 0 {
		slog.Info("replayed offline-queued alerts", "count", replayed)
	}
	return replayed
}

func (m *Manager) recordSuppressed(ctx context.Context, inc model.Incident, ruleKey string, isRecovery bool, reason string) {
	d := model.AlertDelivery{
		EventCode:   inc.EventCode,
		RuleKey:     ruleKey,
		ChannelName: "规则抑制",
		ChannelType: "web",
		Severity:    inc.Severity,
		Title:       inc.Title,
		Message:     inc.Summary,
		IsRecovery:  isRecovery,
		Status:      "suppressed",
		LastError:   reason,
		TriggeredAt: time.Now().UnixMilli(),
	}
	_ = m.st.InsertAlertDelivery(ctx, &d)
}

func ruleKeyForIncident(inc model.Incident) string {
	switch inc.FaultType {
	case "wan_or_isp", "local_network":
		return "incident_critical"
	case "dns_anomaly":
		return "dns_multi_fail"
	case "route_change_degradation":
		return "route_changed"
	case "probe_self":
		return "probe_self_anomaly"
	case "evening_congestion":
		return "latency_baseline_surge"
	default:
		return "consecutive_full_loss"
	}
}

func inMaintenanceWindow(now time.Time, startHHMM, endHHMM string) bool {
	if len(startHHMM) != 5 || len(endHHMM) != 5 {
		return false
	}
	cur := now.Format("15:04")
	if startHHMM <= endHHMM {
		return cur >= startHHMM && cur < endHHMM
	}
	// Overnight window e.g. 23:00 - 05:00
	return cur >= startHHMM || cur < endHHMM
}

func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "******"
	}
	return fmt.Sprintf("%s://%s/***", u.Scheme, u.Host)
}
