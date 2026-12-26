package events

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store"
)

type targetState struct {
	target         model.Target
	downStreak     int
	healthyStreak  int
	status         string // healthy, degraded, down
	lastUpdatedMs  int64
	lastLoss       float64
	lastLatencyMs  *float64
	lastError      string
	lastResolvedIP string
	lastIPVersion  string
	lastStatusCode int
	lastRCode      string
}

// Engine tracks target health state transitions and opens/resolves multi-target
// or single-target incidents while strictly preventing single-site failures from
// being misdiagnosed as home broadband outages.
type Engine struct {
	st         store.Store
	mu         sync.RWMutex
	states     map[int64]*targetState
	openByKey  map[string]*model.Incident // key: "global:<fault_type>" or "target:<id>"
	seq        atomic.Int64
	onIncident func(eventType string, inc model.Incident)
}

func NewEngine(st store.Store, onIncident func(eventType string, inc model.Incident)) *Engine {
	e := &Engine{
		st:         st,
		states:     make(map[int64]*targetState),
		openByKey:  make(map[string]*model.Incident),
		onIncident: onIncident,
	}
	// Initialize monotonic event sequence past any existing SQLite incident ID so restarts on the same day never collide on event_code UNIQUE constraint.
	if maxID, err := st.MaxIncidentID(context.Background()); err == nil && maxID > 0 {
		e.seq.Store(maxID)
	}
	// Restore currently open incidents from SQLite across restarts
	if openList, err := st.ListOpenIncidents(context.Background()); err == nil {
		for i := range openList {
			inc := openList[i]
			key := incidentKey(inc.FaultType, inc.AffectedTargetIDs)
			e.openByKey[key] = &inc
		}
	}
	return e
}

func incidentKey(faultType string, ids []int64) string {
	if faultType == "target_specific" && len(ids) == 1 {
		return fmt.Sprintf("target:%d", ids[0])
	}
	return "global:" + faultType
}

func (e *Engine) nextEventCode() string {
	n := e.seq.Add(1)
	return fmt.Sprintf("INC-%s-%04d", time.Now().Format("20060102"), n)
}

func (e *Engine) SyncTargets(targets []model.Target) {
	e.mu.Lock()
	defer e.mu.Unlock()
	nowMs := time.Now().UnixMilli()
	active := make(map[int64]bool, len(targets))
	enabledSet := make(map[int64]bool, len(targets))
	for _, t := range targets {
		active[t.ID] = true
		if t.Enabled {
			enabledSet[t.ID] = true
		}
		if st, ok := e.states[t.ID]; ok {
			st.target = t
			if !t.Enabled {
				st.downStreak = 0
				st.status = "pending"
			}
		} else {
			e.states[t.ID] = &targetState{target: t, status: "pending"}
		}
	}
	for id := range e.states {
		if !active[id] {
			delete(e.states, id)
		}
	}
	// Auto-resolve stale target_specific incidents when the target was deleted or disabled
	for key, inc := range e.openByKey {
		if inc.FaultType == "target_specific" && len(inc.AffectedTargetIDs) == 1 {
			tid := inc.AffectedTargetIDs[0]
			if !enabledSet[tid] {
				e.resolveIfOpenLocked(context.Background(), key, nowMs)
			}
		}
	}
}

func (e *Engine) GetLatestStatuses() map[int64]model.TargetLatestStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make(map[int64]model.TargetLatestStatus, len(e.states))
	for id, st := range e.states {
		if st.lastUpdatedMs == 0 {
			continue
		}
		loss := st.lastLoss
		out[id] = model.TargetLatestStatus{
			TS:          st.lastUpdatedMs,
			Healthy:     st.status == "healthy",
			StatusLabel: st.status,
			LatencyMs:   st.lastLatencyMs,
			LossRate:    &loss,
			ResolvedIP:  st.lastResolvedIP,
			IPVersion:   st.lastIPVersion,
			StatusCode:  st.lastStatusCode,
			RCode:       st.lastRCode,
			ErrorMsg:    st.lastError,
		}
	}
	return out
}

func (e *Engine) ObserveICMP(ctx context.Context, t model.Target, m model.ICMPMetric) int {
	e.mu.Lock()
	st := e.ensureStateLocked(t)
	st.lastUpdatedMs = m.TS
	st.lastLoss = m.LossRate
	st.lastLatencyMs = m.MedianRTT
	if st.lastLatencyMs == nil {
		st.lastLatencyMs = m.AvgRTT
	}
	st.lastError = m.ErrorMsg
	st.lastResolvedIP = m.ResolvedIP
	st.lastIPVersion = m.IPVersion

	if m.Received == 0 {
		st.downStreak++
		st.healthyStreak = 0
		st.status = "down"
	} else if m.LossRate >= t.LossWarnPct || (m.AvgRTT != nil && t.LatencyWarnMs > 0 && *m.AvgRTT > t.LatencyWarnMs*2) {
		st.downStreak = 0
		st.healthyStreak = 0
		st.status = "degraded"
	} else {
		st.downStreak = 0
		st.healthyStreak++
		st.status = "healthy"
	}
	consec := st.downStreak
	e.mu.Unlock()

	e.evaluate(ctx, t, m.TS)
	return consec
}

func (e *Engine) ObserveTCP(ctx context.Context, t model.Target, m model.TCPMetric) {
	e.mu.Lock()
	st := e.ensureStateLocked(t)
	st.lastUpdatedMs = m.TS
	st.lastLatencyMs = m.ConnectMs
	st.lastResolvedIP = m.ResolvedIP
	st.lastIPVersion = m.IPVersion
	st.lastError = m.ErrorMsg
	if !m.Success {
		st.lastLoss = 100
		st.downStreak++
		st.healthyStreak = 0
		st.status = "down"
	} else {
		st.lastLoss = 0
		st.downStreak = 0
		st.healthyStreak++
		st.status = "healthy"
	}
	e.mu.Unlock()
	e.evaluate(ctx, t, m.TS)
}

func (e *Engine) ObserveDNS(ctx context.Context, t model.Target, m model.DNSMetric) {
	e.mu.Lock()
	st := e.ensureStateLocked(t)
	st.lastUpdatedMs = m.TS
	st.lastLatencyMs = m.LatencyMs
	st.lastRCode = m.RCode
	st.lastError = m.ErrorMsg
	if !m.Success {
		st.lastLoss = 100
		st.downStreak++
		st.healthyStreak = 0
		st.status = "down"
	} else {
		st.lastLoss = 0
		st.downStreak = 0
		st.healthyStreak++
		st.status = "healthy"
	}
	e.mu.Unlock()
	e.evaluate(ctx, t, m.TS)
}

func (e *Engine) ObserveHTTP(ctx context.Context, t model.Target, m model.HTTPMetric) {
	e.mu.Lock()
	st := e.ensureStateLocked(t)
	st.lastUpdatedMs = m.TS
	tot := m.TotalMs
	st.lastLatencyMs = &tot
	st.lastResolvedIP = m.ResolvedIP
	st.lastStatusCode = m.StatusCode
	st.lastError = m.ErrorMsg
	if !m.Success {
		st.lastLoss = 100
		st.downStreak++
		st.healthyStreak = 0
		st.status = "down"
	} else {
		st.lastLoss = 0
		st.downStreak = 0
		st.healthyStreak++
		st.status = "healthy"
	}
	e.mu.Unlock()
	e.evaluate(ctx, t, m.TS)
}

func (e *Engine) ensureStateLocked(t model.Target) *targetState {
	st, ok := e.states[t.ID]
	if !ok {
		st = &targetState{target: t, status: "pending"}
		e.states[t.ID] = st
	} else {
		st.target = t
	}
	return st
}

// evaluate runs layered correlation across gateway, domestic external targets, DNS, and individual targets.
func (e *Engine) evaluate(ctx context.Context, changedTarget model.Target, nowMs int64) {
	e.mu.Lock()
	defer e.mu.Unlock()

	var (
		gatewayDown      bool
		gatewayHealthy   bool
		gatewayNames     []string
		extDownIDs       []int64
		extDownNames     []string
		extHealthyCount  int
		dnsDownIDs       []int64
		dnsDownNames     []string
		dnsHealthyCount  int
		ipTargetsHealthy int
	)

	for _, st := range e.states {
		if !st.target.Enabled || st.lastUpdatedMs == 0 {
			continue
		}
		isDown := st.downStreak >= 3
		isHealthy := st.status == "healthy"
		grp := st.target.GroupName

		if grp == "家庭路由器" || grp == "家庭局域网" || grp == "光猫" {
			if isDown {
				gatewayDown = true
				gatewayNames = append(gatewayNames, st.target.Name)
			} else if isHealthy {
				gatewayHealthy = true
			}
			continue
		}
		if st.target.ProbeType == "dns" {
			if isDown {
				dnsDownIDs = append(dnsDownIDs, st.target.ID)
				dnsDownNames = append(dnsDownNames, st.target.Name)
			} else if isHealthy {
				dnsHealthyCount++
			}
			continue
		}
		// Core or domestic external targets
		if grp != "国际互联网" && grp != "AI服务" {
			if isDown {
				extDownIDs = append(extDownIDs, st.target.ID)
				extDownNames = append(extDownNames, st.target.Name)
			} else if isHealthy {
				extHealthyCount++
				if st.target.ProbeType == "icmp" || st.target.ProbeType == "tcp" {
					ipTargetsHealthy++
				}
			}
		}
	}

	// Rule 1 (L2): Gateway + external targets both down -> Local network / router suspected
	if gatewayDown && len(extDownIDs) >= 1 {
		e.openOrUpdateLocked(ctx, "global:local_network", model.Incident{
			Severity:          "critical",
			FaultType:         "local_network",
			Scope:             "家庭局域网与全部外网目标",
			LikelyLayer:       "L2 家庭局域网及默认网关",
			Confidence:        88,
			Title:             "疑似家庭局域网或默认网关异常",
			Summary:           "检测到家庭默认网关与外网目标同时连续不可达，建议优先排查探针网线、交换机或家庭路由器状态。",
			Evidence:          []string{fmt.Sprintf("局域网/网关异常: %v", gatewayNames), fmt.Sprintf("同步不可达外网目标(%d个): %v", len(extDownNames), extDownNames)},
			CounterEvidence:   []string{},
			AffectedTargetIDs: extDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:local_network", nowMs)
	}

	// Rule 2 (L3): Gateway healthy, >=2 independent external domestic targets down -> WAN / ISP access suspected
	if !gatewayDown && len(extDownIDs) >= 2 {
		ev := []string{fmt.Sprintf("多个独立外网目标连续3周期不可达(%d个): %v", len(extDownNames), extDownNames)}
		if gatewayHealthy {
			ev = append(ev, "家庭默认网关探测保持正常，可初步排除局域网侧完全中断")
		}
		cev := []string{}
		if extHealthyCount > 0 {
			cev = append(cev, fmt.Sprintf("仍有 %d 个国内/核心目标可正常连通，可能为局部路由或运营商区域抖动", extHealthyCount))
		}
		e.openOrUpdateLocked(ctx, "global:wan_or_isp", model.Incident{
			Severity:          "critical",
			FaultType:         "wan_or_isp",
			Scope:             fmt.Sprintf("%d 个外网目标", len(extDownIDs)),
			LikelyLayer:       "L3 运营商接入网络 / WAN 出口",
			Confidence:        82,
			Title:             "疑似家庭宽带 WAN 出口或运营商接入异常",
			Summary:           "本地网关正常但多个独立外网监测目标同时连续不可达，疑似光猫拨号、WAN 出口或运营商接入网故障。",
			Evidence:          ev,
			CounterEvidence:   cev,
			AffectedTargetIDs: extDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:wan_or_isp", nowMs)
	}

	// Rule 5 (L7 DNS): Multiple DNS targets down while IP connectivity is healthy
	if len(dnsDownIDs) >= 2 && ipTargetsHealthy >= 1 {
		e.openOrUpdateLocked(ctx, "global:dns_anomaly", model.Incident{
			Severity:          "warning",
			FaultType:         "dns_anomaly",
			Scope:             fmt.Sprintf("%d 个 DNS 解析目标", len(dnsDownIDs)),
			LikelyLayer:       "L7 DNS 服务",
			Confidence:        80,
			Title:             "疑似 DNS 解析服务异常",
			Summary:           "检测到多个 DNS 解析任务连续失败，同时 IP 层连通性仍正常，疑似 DNS 服务器不可用或 53/853 端口受限。",
			Evidence:          []string{fmt.Sprintf("连续失败的 DNS 目标: %v", dnsDownNames), fmt.Sprintf("同期仍有 %d 个 IP/TCP 目标连通正常", ipTargetsHealthy)},
			CounterEvidence:   []string{},
			AffectedTargetIDs: dnsDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:dns_anomaly", nowMs)
	}

	// Rule 10 (Target-specific): Single target down for >=3 cycles while global broadband is healthy.
	// Explicitly never labeled as broadband failure!
	if st, ok := e.states[changedTarget.ID]; ok {
		tKey := fmt.Sprintf("target:%d", changedTarget.ID)
		globalOutage := e.openByKey["global:local_network"] != nil || e.openByKey["global:wan_or_isp"] != nil
		if st.downStreak >= 3 && !globalOutage {
			e.openOrUpdateLocked(ctx, tKey, model.Incident{
				Severity:    "warning",
				FaultType:   "target_specific",
				Scope:       fmt.Sprintf("单一目标：%s", changedTarget.Name),
				LikelyLayer: "L7 目标服务或特定路径",
				Confidence:  75,
				Title:       fmt.Sprintf("单一目标不可达：%s", changedTarget.Name),
				Summary:     fmt.Sprintf("仅 %s (%s) 连续 %d 周期不可达，其他对照目标正常，优先判断为目标服务异常、访问受限或特定链路问题，不判定为家庭宽带故障。", changedTarget.Name, changedTarget.Address, st.downStreak),
				Evidence: []string{
					fmt.Sprintf("目标地址: %s (%s)", changedTarget.Address, changedTarget.ProbeType),
					fmt.Sprintf("连续失败周期: %d，最近错误: %s", st.downStreak, st.lastError),
				},
				CounterEvidence: []string{
					fmt.Sprintf("其他正常外部对照目标数量: %d", extHealthyCount),
				},
				AffectedTargetIDs: []int64{changedTarget.ID},
				StartedAt:         nowMs,
			})
		} else if st.healthyStreak >= 2 {
			e.resolveIfOpenLocked(ctx, tKey, nowMs)
		}
	}
}

func (e *Engine) openOrUpdateLocked(ctx context.Context, key string, candidate model.Incident) {
	if existing, ok := e.openByKey[key]; ok {
		existing.Evidence = candidate.Evidence
		existing.CounterEvidence = candidate.CounterEvidence
		existing.AffectedTargetIDs = candidate.AffectedTargetIDs
		existing.DurationSec = (time.Now().UnixMilli() - existing.StartedAt) / 1000
		if err := e.st.UpdateIncident(ctx, existing); err != nil {
			slog.Warn("update incident failed", "err", err)
		}
		return
	}
	candidate.EventCode = e.nextEventCode()
	candidate.Status = "open"
	if err := e.st.CreateIncident(ctx, &candidate); err != nil {
		slog.Error("create incident failed", "err", err)
		return
	}
	cp := candidate
	e.openByKey[key] = &cp
	if e.onIncident != nil {
		e.onIncident("incident_opened", cp)
	}
}

func (e *Engine) resolveIfOpenLocked(ctx context.Context, key string, nowMs int64) {
	existing, ok := e.openByKey[key]
	if !ok {
		return
	}
	existing.Status = "resolved"
	existing.ResolvedAt = &nowMs
	dur := (nowMs - existing.StartedAt) / 1000
	if dur < 1 {
		dur = 1
	}
	existing.DurationSec = dur
	if err := e.st.UpdateIncident(ctx, existing); err != nil {
		slog.Warn("resolve incident failed", "err", err)
	}
	cp := *existing
	delete(e.openByKey, key)
	if e.onIncident != nil {
		e.onIncident("incident_resolved", cp)
	}
}

func (e *Engine) ManualResolve(ctx context.Context, id int64) (*model.Incident, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	inc, err := e.st.GetIncident(ctx, id)
	if err != nil || inc == nil {
		return nil, err
	}
	if inc.Status == "resolved" {
		return inc, nil
	}
	nowMs := time.Now().UnixMilli()
	inc.Status = "resolved"
	inc.ResolvedAt = &nowMs
	inc.DurationSec = max((nowMs-inc.StartedAt)/1000, 1)
	if err := e.st.UpdateIncident(ctx, inc); err != nil {
		return nil, err
	}
	for k, v := range e.openByKey {
		if v.ID == id {
			delete(e.openByKey, k)
		}
	}
	if e.onIncident != nil {
		e.onIncident("incident_resolved", *inc)
	}
	return inc, nil
}
