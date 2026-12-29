package events

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store"
)

type ProbeHealthProvider interface {
	Latest() model.SysMetric
}

type targetState struct {
	target         model.Target
	downStreak     int
	healthyStreak  int
	status         string // healthy, degraded, down, pending
	lastUpdatedMs  int64
	lastLoss       float64
	lastLatencyMs  *float64
	lastJitterMs   *float64
	lastError      string
	lastResolvedIP string
	lastIPVersion  string
	lastStatusCode int
	lastRCode      string
}

// Engine implements the layered L1-L7 12-scenario rule-based fault diagnosis engine.
// Every diagnosis explicitly outputs evidence, counter-evidence, confidence, and troubleshooting steps,
// and strictly phrases findings as hypotheses rather than confirmed root causes.
type Engine struct {
	st          store.Store
	mu          sync.RWMutex
	states      map[int64]*targetState
	openByKey   map[string]*model.Incident
	seq         atomic.Int64
	onIncident  func(eventType string, inc model.Incident)
	sysProvider ProbeHealthProvider
	lastNICErr  int64
	homeISP     string // optional configured home ISP group: 国内电信 / 国内移动 / 国内联通
}

func NewEngine(st store.Store, onIncident func(eventType string, inc model.Incident)) *Engine {
	e := &Engine{
		st:         st,
		states:     make(map[int64]*targetState),
		openByKey:  make(map[string]*model.Incident),
		onIncident: onIncident,
	}
	if maxID, err := st.MaxIncidentID(context.Background()); err == nil && maxID > 0 {
		e.seq.Store(maxID)
	}
	if openList, err := st.ListOpenIncidents(context.Background()); err == nil {
		for i := range openList {
			inc := openList[i]
			key := incidentKey(inc.FaultType, inc.AffectedTargetIDs)
			e.openByKey[key] = &inc
		}
	}
	return e
}

func (e *Engine) SetSysHealthProvider(p ProbeHealthProvider) {
	e.mu.Lock()
	e.sysProvider = p
	e.mu.Unlock()
}

func (e *Engine) SetHomeISP(ispGroup string) {
	e.mu.Lock()
	e.homeISP = strings.TrimSpace(ispGroup)
	e.mu.Unlock()
}

func incidentKey(faultType string, ids []int64) string {
	if (faultType == "target_specific" || faultType == "route_change_degradation") && len(ids) == 1 {
		return fmt.Sprintf("%s:%d", faultType, ids[0])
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
	for key, inc := range e.openByKey {
		if inc.FaultType == "target_specific" && len(inc.AffectedTargetIDs) == 1 {
			if !enabledSet[inc.AffectedTargetIDs[0]] {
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
			JitterMs:    st.lastJitterMs,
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
	st.lastJitterMs = m.Jitter
	st.lastError = m.ErrorMsg
	st.lastResolvedIP = m.ResolvedIP
	st.lastIPVersion = m.IPVersion

	if m.LoadTestTag {
		// Active speedtest / bufferbloat saturation: keep telemetry visible without triggering false broadband outage alarms
		consec := st.downStreak
		e.mu.Unlock()
		return consec
	}

	if m.Received == 0 {
		st.downStreak++
		st.healthyStreak = 0
		st.status = "down"
	} else if (m.LossRate > 0 && (t.LossWarnPct <= 0 || m.LossRate >= t.LossWarnPct)) || (m.AvgRTT != nil && t.LatencyWarnMs > 0 && *m.AvgRTT > t.LatencyWarnMs*2) {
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

// ObserveRouteTrace implements Rule 11 (L4): route path change accompanied by notable latency increase.
func (e *Engine) ObserveRouteTrace(ctx context.Context, cur model.RouteTrace, prev *model.RouteTrace) {
	if prev == nil || !cur.PathChanged || cur.DestAvgMs == nil || prev.DestAvgMs == nil {
		return
	}
	delta := *cur.DestAvgMs - *prev.DestAvgMs
	if delta < 25.0 || *cur.DestAvgMs < *prev.DestAvgMs*1.35 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	key := fmt.Sprintf("route_change_degradation:%d", cur.TargetID)
	name := cur.TargetName
	if name == "" {
		name = cur.Address
	}
	e.openOrUpdateLocked(ctx, key, model.Incident{
		Severity:    "warning",
		FaultType:   "route_change_degradation",
		Scope:       fmt.Sprintf("目标 %s (%s)", name, cur.Address),
		LikelyLayer: "L4 运营商骨干/路由路径调整",
		Confidence:  78,
		Title:       fmt.Sprintf("疑似路由路径变化导致延迟升高：%s", name),
		Summary:     fmt.Sprintf("检测到 %s 路由路径发生变化，且终点平均时延由 %.1f ms 上升至 %.1f ms（+%.1f ms），疑似运营商路由调整或绕行影响访问质量。", name, *prev.DestAvgMs, *cur.DestAvgMs, delta),
		Evidence: append([]string{
			fmt.Sprintf("终点时延变化: %.1f ms → %.1f ms (+%.1f ms)", *prev.DestAvgMs, *cur.DestAvgMs, delta),
			fmt.Sprintf("跳数变化: %+d，当前总跳数: %d", cur.Analysis.HopCountDelta, cur.TotalHops),
		}, cur.Analysis.Reasons...),
		CounterEvidence: cur.Analysis.CounterEvidence,
		TroubleshootingSteps: []string{
			"在「路由分析」页面对比本次与历史 MTR 路径，定位时延跃升起始跳与 ASN",
			"观察 15~30 分钟确认是否为运营商临时割接或 BGP 路由收敛抖动",
			"若持续绕行且影响业务，保留 MTR 截图与时间点供运营商核查",
		},
		AffectedTargetIDs: []int64{cur.TargetID},
		StartedAt:         cur.TS,
	})
}

// ObserveUplinkSaturation implements Rule 8 (L3): WAN upload near saturation + multiple targets experiencing elevated RTT.
func (e *Engine) ObserveUplinkSaturation(ctx context.Context, uploadUtilPct float64, nowMs int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if uploadUtilPct < 85.0 {
		e.resolveIfOpenLocked(ctx, "global:uplink_bufferbloat", nowMs)
		return
	}
	var highLatNames []string
	var highLatIDs []int64
	for _, st := range e.states {
		if !st.target.Enabled || st.lastLatencyMs == nil || st.target.LatencyWarnMs <= 0 {
			continue
		}
		if *st.lastLatencyMs >= st.target.LatencyWarnMs*1.5 {
			highLatNames = append(highLatNames, st.target.Name)
			highLatIDs = append(highLatIDs, st.target.ID)
		}
	}
	if len(highLatIDs) >= 2 {
		e.openOrUpdateLocked(ctx, "global:uplink_bufferbloat", model.Incident{
			Severity:    "warning",
			FaultType:   "uplink_bufferbloat",
			Scope:       fmt.Sprintf("%d 个外网目标延迟同步升高", len(highLatIDs)),
			LikelyLayer: "L3 家庭出口上行拥塞 / Bufferbloat",
			Confidence:  84,
			Title:       "疑似 WAN 上行满载引发缓冲膨胀（Bufferbloat）",
			Summary:     fmt.Sprintf("检测到 WAN 口上行利用率达 %.1f%%，同期 %d 个外部目标延迟显著升高，疑似局域网设备大流量上传占满上行带宽造成排队延迟。", uploadUtilPct, len(highLatIDs)),
			Evidence: []string{
				fmt.Sprintf("WAN 上行利用率: %.1f%%", uploadUtilPct),
				fmt.Sprintf("延迟显著升高目标: %v", highLatNames),
			},
			CounterEvidence: []string{"如正在主动执行宽带测速或大文件网盘备份，属预期高负载现象"},
			TroubleshootingSteps: []string{
				"排查局域网内是否有 NAS 同步、P2P/PT 上传、视频会议或云盘备份占满上行",
				"在路由器/软路由开启 SQM（CAKE 或 FQ-CoDel）并将上行限速设为签约带宽的 85%~90%",
			},
			AffectedTargetIDs: highLatIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:uplink_bufferbloat", nowMs)
	}
}

// EvaluatePeriodicRules implements Rule 7 (L4): multi-day evening peak (19:00-23:00) periodic congestion detection.
func (e *Engine) EvaluatePeriodicRules(ctx context.Context) {
	now := time.Now()
	fromMs := now.Add(-4 * 24 * time.Hour).UnixMilli()
	rollups, err := e.st.QueryRollups(ctx, "1h", 0, fromMs, now.UnixMilli())
	if err != nil || len(rollups) < 24 {
		return
	}

	var dayRTTs []float64
	peakDays := map[string]struct {
		rttSum  float64
		rttCnt  int
		lossSum float64
		cnt     int
	}{}

	for _, ru := range rollups {
		if ru.ProbeType != "icmp" || ru.AvgRTT == nil {
			continue
		}
		tm := time.UnixMilli(ru.BucketTS).In(time.Local)
		hr := tm.Hour()
		if hr >= 9 && hr <= 16 {
			dayRTTs = append(dayRTTs, *ru.AvgRTT)
		} else if hr >= 19 && hr <= 22 {
			dKey := tm.Format("2006-01-02")
			cur := peakDays[dKey]
			cur.rttSum += *ru.AvgRTT
			cur.rttCnt++
			cur.lossSum += ru.AvgLoss
			cur.cnt++
			peakDays[dKey] = cur
		}
	}
	if len(dayRTTs) < 6 || len(peakDays) < 2 {
		return
	}
	var daySum float64
	for _, v := range dayRTTs {
		daySum += v
	}
	dayBase := daySum / float64(len(dayRTTs))

	congestedDays := make([]string, 0)
	for day, st := range peakDays {
		if st.rttCnt == 0 {
			continue
		}
		pAvg := st.rttSum / float64(st.rttCnt)
		pLoss := st.lossSum / float64(st.cnt)
		if (pAvg >= dayBase*1.5 && pAvg-dayBase >= 15) || pLoss >= 1.5 {
			congestedDays = append(congestedDays, fmt.Sprintf("%s(均延%.1fms/丢包%.2f%%)", day, pAvg, pLoss))
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	nowMs := now.UnixMilli()
	if len(congestedDays) >= 2 {
		e.openOrUpdateLocked(ctx, "global:evening_congestion", model.Incident{
			Severity:    "warning",
			FaultType:   "evening_congestion",
			Scope:       "晚高峰时段（19:00–23:00）全网访问质量",
			LikelyLayer: "L4 运营商接入/省网周期性拥塞",
			Confidence:  76,
			Title:       "疑似晚高峰周期性网络拥塞",
			Summary:     fmt.Sprintf("连续 %d 天晚高峰（19:00–23:00）延迟显著高于日间基线（%.1f ms）或出现丢包，疑似运营商接入汇聚层或跨网出口晚高峰拥塞。", len(congestedDays), dayBase),
			Evidence: []string{
				fmt.Sprintf("日间基线（09:00–17:00）平均时延: %.1f ms", dayBase),
				fmt.Sprintf("异常晚高峰日期: %s", strings.Join(congestedDays, "；")),
			},
			CounterEvidence: []string{"需结合家庭晚间用网高峰（4K流媒体、下载、游戏更新）排除内网带宽打满"},
			TroubleshootingSteps: []string{
				"打开「网络质量 → 日历热力图」对比每日 19:00–23:00 色块规律",
				"在晚高峰期间观察家庭局域网出口流量与默认网关时延，确认网关自身无拥塞",
				"若网关正常而外网多目标同步劣化，建议导出多日对比数据作为运营商报障依据",
			},
			AffectedTargetIDs: []int64{},
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:evening_congestion", nowMs)
	}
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

// evaluate runs layered L1-L7 multi-target correlation across Rules 1,2,3,4,5,6,9,10,12.
func (e *Engine) evaluate(ctx context.Context, changedTarget model.Target, nowMs int64) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Rule 12 (L1): Check Linux probe self health first; if unhealthy, lower confidence of all L2-L7 findings!
	probeSelfAnomalous := false
	var probeSelfReasons []string
	if e.sysProvider != nil {
		sm := e.sysProvider.Latest()
		cpuThresh := 85.0
		lagThresh := 500.0
		if rules, err := e.st.ListAlertRules(ctx); err == nil {
			for _, r := range rules {
				if r.RuleKey == "probe_self_anomaly" {
					if r.ThresholdValue > 0 {
						cpuThresh = r.ThresholdValue
					}
					if r.ThresholdExtra > 0 {
						lagThresh = r.ThresholdExtra
					}
					break
				}
			}
		}
		if sm.CPUPct > cpuThresh {
			probeSelfAnomalous = true
			probeSelfReasons = append(probeSelfReasons, fmt.Sprintf("探针进程 CPU 占用过高 (%.1f%% > %.0f%%)", sm.CPUPct, cpuThresh))
		}
		if sm.ScheduleLagMs > lagThresh {
			probeSelfAnomalous = true
			probeSelfReasons = append(probeSelfReasons, fmt.Sprintf("探针调度延迟过高 (%.0f ms > %.0f ms)", sm.ScheduleLagMs, lagThresh))
		}
		if e.lastNICErr > 0 && sm.NICErrors-e.lastNICErr >= 20 {
			probeSelfAnomalous = true
			probeSelfReasons = append(probeSelfReasons, fmt.Sprintf("探针本机网卡错包/丢包增长 (+%d)", sm.NICErrors-e.lastNICErr))
		}
		e.lastNICErr = sm.NICErrors
	}

	if probeSelfAnomalous {
		e.openOrUpdateLocked(ctx, "global:probe_self", model.Incident{
			Severity:        "warning",
			FaultType:       "probe_self",
			Scope:           "Linux 探针宿主机自身",
			LikelyLayer:     "L1 Linux 探针自身",
			Confidence:      90,
			Title:           "检测到探针自身资源/调度异常（已降低其他诊断置信度）",
			Summary:         "探针自身出现高 CPU、调度延迟或本机网卡错包，同期外网时延/丢包指标可能受到本机瓶颈干扰，已自动降低其他网络诊断置信度。",
			Evidence:        probeSelfReasons,
			CounterEvidence: []string{},
			TroubleshootingSteps: []string{
				"检查探针宿主机 CPU/IO 负载与其他高占用容器",
				"检查网线、网卡驱动及 ethtool -S 错包计数",
				"在「系统设置」适当降低高频目标数或并发探测上限",
			},
			AffectedTargetIDs: []int64{},
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:probe_self", nowMs)
	}

	adjustConfidence := func(base int, cev []string) (int, []string) {
		if probeSelfAnomalous {
			base = max(base-25, 30)
			cev = append(cev, "注意：同期检测到 L1 探针自身资源/网卡异常，已自动下调本诊断置信度")
		}
		return base, cev
	}

	var (
		gatewayDown      bool
		gatewayHealthy   bool
		gatewayNames     []string
		extDownIDs       []int64
		extDownNames     []string
		extHealthyCount  int
		intlDownIDs      []int64
		intlDownNames    []string
		intlHealthyCount int
		dnsDownIDs       []int64
		dnsDownNames     []string
		ipTargetsHealthy int
		icmpHealthyCount int
		appDownIDs       []int64
		appDownNames     []string
		v4HealthyCount   int
		v6DownIDs        []int64
		v6DownNames      []string
		v6HealthyCount   int
		ispHealthy       = map[string]int{}
		ispDownIDs       = map[string][]int64{}
		ispDownNames     = map[string][]string{}
	)

	for _, st := range e.states {
		if !st.target.Enabled || st.lastUpdatedMs == 0 {
			continue
		}
		isDown := st.downStreak >= 3
		isHealthy := st.status == "healthy"
		grp := st.target.GroupName
		ipVer := st.lastIPVersion
		if ipVer == "" {
			ipVer = st.target.IPVersion
		}

		if ipVer == "ipv6" {
			if isDown {
				v6DownIDs = append(v6DownIDs, st.target.ID)
				v6DownNames = append(v6DownNames, st.target.Name)
			} else if isHealthy {
				v6HealthyCount++
			}
		} else if grp != "家庭路由器" && grp != "家庭局域网" && grp != "光猫" {
			if isHealthy {
				v4HealthyCount++
			}
		}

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
			}
			continue
		}

		if st.target.ProbeType == "icmp" && isHealthy {
			icmpHealthyCount++
		}
		if (st.target.ProbeType == "tcp" || st.target.ProbeType == "http") && isDown {
			appDownIDs = append(appDownIDs, st.target.ID)
			appDownNames = append(appDownNames, st.target.Name)
		}

		if grp == "国内电信" || grp == "国内移动" || grp == "国内联通" {
			if isDown {
				ispDownIDs[grp] = append(ispDownIDs[grp], st.target.ID)
				ispDownNames[grp] = append(ispDownNames[grp], st.target.Name)
			} else if isHealthy {
				ispHealthy[grp]++
			}
		}

		if grp == "国际互联网" || grp == "国际公共DNS" || grp == "AI服务" {
			if isDown {
				intlDownIDs = append(intlDownIDs, st.target.ID)
				intlDownNames = append(intlDownNames, st.target.Name)
			} else if isHealthy {
				intlHealthyCount++
			}
			continue
		}

		// Domestic / core external targets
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

	// Rule 1 (L2): Gateway + external targets both down -> Local network / router suspected
	if gatewayDown && len(extDownIDs) >= 1 {
		conf, cev := adjustConfidence(88, []string{})
		e.openOrUpdateLocked(ctx, "global:local_network", model.Incident{
			Severity:        "critical",
			FaultType:       "local_network",
			Scope:           "家庭局域网与全部外网目标",
			LikelyLayer:     "L2 家庭局域网及默认网关",
			Confidence:      conf,
			Title:           "疑似家庭局域网或默认网关异常",
			Summary:         "检测到家庭默认网关与外网目标同时连续不可达，疑似探针网卡、网线、交换机或家庭路由器异常。",
			Evidence:        []string{fmt.Sprintf("局域网/网关异常: %v", gatewayNames), fmt.Sprintf("同步不可达外网目标(%d个): %v", len(extDownNames), extDownNames)},
			CounterEvidence: cev,
			TroubleshootingSteps: []string{
				"检查探针服务器网线连接、网卡链路状态（ethtool / ip link）与交换机端口灯",
				"检查家庭主路由器是否死机、重启或 DHCP/ARP 异常",
				"尝试从局域网其他终端 Ping 默认网关确认是否为全屋断网",
			},
			AffectedTargetIDs: extDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:local_network", nowMs)
	}

	// Rule 2 (L3): Gateway healthy, >=2 independent external domestic targets down -> WAN / ISP access suspected
	if !gatewayDown && len(extDownIDs) >= 2 {
		ev := []string{fmt.Sprintf("多个独立国内/核心外网目标连续3周期不可达(%d个): %v", len(extDownNames), extDownNames)}
		if gatewayHealthy {
			ev = append(ev, "家庭默认网关探测保持正常，可初步排除局域网侧完全中断")
		}
		cev := []string{}
		if extHealthyCount > 0 {
			cev = append(cev, fmt.Sprintf("仍有 %d 个国内/核心目标可正常连通，可能为局部路由或运营商区域抖动", extHealthyCount))
		}
		conf, cev := adjustConfidence(84, cev)
		e.openOrUpdateLocked(ctx, "global:wan_or_isp", model.Incident{
			Severity:        "critical",
			FaultType:       "wan_or_isp",
			Scope:           fmt.Sprintf("%d 个外网目标", len(extDownIDs)),
			LikelyLayer:     "L3 运营商接入网络 / WAN 出口",
			Confidence:      conf,
			Title:           "疑似家庭宽带 WAN 出口或运营商接入异常",
			Summary:         "本地网关正常但多个独立外网监测目标同时连续不可达，疑似光猫光衰/掉线、PPPoE 拨号中断或运营商接入网故障。",
			Evidence:        ev,
			CounterEvidence: cev,
			TroubleshootingSteps: []string{
				"检查光猫 LOS/PON 指示灯状态，确认光纤链路未中断",
				"登录路由器查看 WAN 口 PPPoE/DHCP 获取状态与拨号日志",
				"在「故障中心」导出本次故障现场取证包，作为联系宽带运营商报障的客观依据",
			},
			AffectedTargetIDs: extDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:wan_or_isp", nowMs)
	}

	// Rule 3 (L5): Home ISP targets healthy, >=2 targets in another ISP down -> Cross-ISP interconnection suspected
	otherISPDownIDs := []int64{}
	otherISPDownLabels := []string{}
	healthyISPGroups := []string{}
	for _, g := range []string{"国内电信", "国内移动", "国内联通"} {
		if ispHealthy[g] > 0 {
			healthyISPGroups = append(healthyISPGroups, g)
		}
		if e.homeISP != "" && g == e.homeISP {
			continue
		}
		if len(ispDownIDs[g]) >= 2 {
			otherISPDownIDs = append(otherISPDownIDs, ispDownIDs[g]...)
			otherISPDownLabels = append(otherISPDownLabels, fmt.Sprintf("%s(%v)", g, ispDownNames[g]))
		}
	}
	if len(healthyISPGroups) >= 1 && len(otherISPDownIDs) >= 2 && e.openByKey["global:wan_or_isp"] == nil {
		conf, cev := adjustConfidence(78, []string{"需排除被测运营商目标节点自身维护或限速"})
		e.openOrUpdateLocked(ctx, "global:cross_isp", model.Incident{
			Severity:        "warning",
			FaultType:       "cross_isp",
			Scope:           strings.Join(otherISPDownLabels, "、"),
			LikelyLayer:     "L5 跨运营商互联",
			Confidence:      conf,
			Title:           "疑似跨运营商互联质量异常",
			Summary:         fmt.Sprintf("当前 %v 分组目标访问正常，而 %s 多个目标同时异常，疑似三大运营商之间跨网互联拥塞或路由异常。", healthyISPGroups, strings.Join(otherISPDownLabels, "、")),
			Evidence:        []string{fmt.Sprintf("正常运营商分组: %v", healthyISPGroups), fmt.Sprintf("异常跨网目标: %s", strings.Join(otherISPDownLabels, "；"))},
			CounterEvidence: cev,
			TroubleshootingSteps: []string{
				"对异常运营商目标执行 MTR 路由追踪，查看跨网互联跳（如 163/169/CMNET 边界）丢包与延迟",
				"检查 DNS 是否错误返回了非本运营商的 CDN 节点 IP",
			},
			AffectedTargetIDs: otherISPDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:cross_isp", nowMs)
	}

	// Rule 4 (L6): Domestic targets healthy, >=2 international targets down -> International path/environment issue
	if extHealthyCount >= 2 && len(intlDownIDs) >= 2 && e.openByKey["global:wan_or_isp"] == nil {
		cev := []string{}
		if intlHealthyCount > 0 {
			cev = append(cev, fmt.Sprintf("仍有 %d 个国际目标正常，可能为特定方向出口或单条国际海缆抖动", intlHealthyCount))
		}
		conf, cev := adjustConfidence(80, cev)
		e.openOrUpdateLocked(ctx, "global:international_issue", model.Incident{
			Severity:        "warning",
			FaultType:       "international_issue",
			Scope:           fmt.Sprintf("%d 个国际目标", len(intlDownIDs)),
			LikelyLayer:     "L6 国际互联网出口/访问环境",
			Confidence:      conf,
			Title:           "疑似国际互联网出口路径或访问环境异常",
			Summary:         fmt.Sprintf("国内目标访问正常（%d 个正常），但 %d 个国际目标同时连续异常，疑似国际出口拥塞、跨境路由抖动或访问环境受限。", extHealthyCount, len(intlDownIDs)),
			Evidence:        []string{fmt.Sprintf("正常国内对照目标: %d 个", extHealthyCount), fmt.Sprintf("异常国际目标: %v", intlDownNames)},
			CounterEvidence: cev,
			TroubleshootingSteps: []string{
				"对异常国际目标发起 MTR 追踪，观察是否在国内国际出口跳之后中断",
				"如使用了透明代理/软路由分流，请同步检查分流节点健康状态",
			},
			AffectedTargetIDs: intlDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:international_issue", nowMs)
	}

	// Rule 5 (L7 DNS): Multiple DNS targets down while IP connectivity is healthy
	if len(dnsDownIDs) >= 2 && ipTargetsHealthy >= 1 {
		conf, cev := adjustConfidence(82, []string{})
		e.openOrUpdateLocked(ctx, "global:dns_anomaly", model.Incident{
			Severity:        "warning",
			FaultType:       "dns_anomaly",
			Scope:           fmt.Sprintf("%d 个 DNS 解析目标", len(dnsDownIDs)),
			LikelyLayer:     "L7 DNS 解析服务",
			Confidence:      conf,
			Title:           "疑似 DNS 解析服务异常",
			Summary:         "检测到多个 DNS 解析任务连续失败，同时 IP 层连通性保持正常，疑似上游 DNS 服务器不可达、路由器 DNS 转发异常或 53/853 端口受限。",
			Evidence:        []string{fmt.Sprintf("连续失败的 DNS 目标: %v", dnsDownNames), fmt.Sprintf("同期仍有 %d 个 IP/TCP 目标连通正常", ipTargetsHealthy)},
			CounterEvidence: cev,
			TroubleshootingSteps: []string{
				"在「DNS分析」对比 UDP/TCP/DoT/DoH 不同协议成功率，判断是否为明文 UDP 53 异常",
				"检查路由器本地 DNS 缓存服务（dnsmasq/AdGuardHome/SmartDNS）状态",
			},
			AffectedTargetIDs: dnsDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:dns_anomaly", nowMs)
	}

	// Rule 6 (L7 Transport/App): ICMP healthy while >=2 TCP/HTTPS targets down
	if icmpHealthyCount >= 2 && len(appDownIDs) >= 2 && e.openByKey["global:wan_or_isp"] == nil {
		conf, cev := adjustConfidence(76, []string{"需核对目标网站是否存在临时反自动化限流或证书过期"})
		e.openOrUpdateLocked(ctx, "global:transport_or_app", model.Incident{
			Severity:        "warning",
			FaultType:       "transport_or_app",
			Scope:           fmt.Sprintf("%d 个 TCP/HTTPS 目标", len(appDownIDs)),
			LikelyLayer:     "L7 传输层策略或应用服务",
			Confidence:      conf,
			Title:           "疑似传输层(TCP/TLS)策略或应用服务异常",
			Summary:         fmt.Sprintf("ICMP 基础连通性正常（%d 个正常），但 %d 个 TCP/HTTPS 应用目标连续建连或请求失败，疑似防火墙策略、MTU/MSS 分片异常、TLS 拦截或上游服务异常。", icmpHealthyCount, len(appDownIDs)),
			Evidence:        []string{fmt.Sprintf("正常 ICMP 对照目标: %d 个", icmpHealthyCount), fmt.Sprintf("异常 TCP/HTTPS 目标: %v", appDownNames)},
			CounterEvidence: cev,
			TroubleshootingSteps: []string{
				"查看「应用体验」报错分类，区分 TLS 握手失败、HTTP 403/429 限制与 TCP 超时",
				"排查路由器 MTU（PPPoE 推荐 1492）或 TCP MSS 钳制配置是否异常",
			},
			AffectedTargetIDs: appDownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:transport_or_app", nowMs)
	}

	// Rule 9 (L4 IPv6): IPv4 healthy, >=2 IPv6 targets down (or all configured IPv6 targets down when >=1 and v6Healthy==0)
	if v4HealthyCount >= 2 && len(v6DownIDs) >= 1 && v6HealthyCount == 0 && e.openByKey["global:wan_or_isp"] == nil {
		conf, cev := adjustConfidence(80, []string{})
		e.openOrUpdateLocked(ctx, "global:ipv6_issue", model.Incident{
			Severity:        "warning",
			FaultType:       "ipv6_issue",
			Scope:           fmt.Sprintf("%d 个 IPv6 目标", len(v6DownIDs)),
			LikelyLayer:     "L4 IPv6 路径或前缀委派配置",
			Confidence:      conf,
			Title:           "疑似 IPv6 路径或本地 IPv6 配置异常",
			Summary:         fmt.Sprintf("IPv4 访问保持正常（%d 个目标正常），但已启用的 IPv6 目标全部异常（%v），疑似光猫/路由器 IPv6 PD 前缀租约失效或运营商 IPv6 网关故障。", v4HealthyCount, v6DownNames),
			Evidence:        []string{fmt.Sprintf("正常 IPv4 目标: %d 个", v4HealthyCount), fmt.Sprintf("异常 IPv6 目标: %v", v6DownNames)},
			CounterEvidence: cev,
			TroubleshootingSteps: []string{
				"检查路由器 WAN 口是否正常获取到 IPv6-PD 前缀及默认路由",
				"检查探针服务器是否保留了过期 IPv6 地址导致源地址选择错误",
			},
			AffectedTargetIDs: v6DownIDs,
			StartedAt:         nowMs,
		})
	} else {
		e.resolveIfOpenLocked(ctx, "global:ipv6_issue", nowMs)
	}

	// Rule 10 (Target-specific): Single target down while global broadband is healthy — NEVER blame home broadband!
	if st, ok := e.states[changedTarget.ID]; ok {
		tKey := fmt.Sprintf("target_specific:%d", changedTarget.ID)
		globalOutage := e.openByKey["global:local_network"] != nil || e.openByKey["global:wan_or_isp"] != nil
		if st.downStreak >= 3 && !globalOutage {
			conf, cev := adjustConfidence(75, []string{fmt.Sprintf("其他正常外部对照目标数量: %d", extHealthyCount)})
			e.openOrUpdateLocked(ctx, tKey, model.Incident{
				Severity:    "warning",
				FaultType:   "target_specific",
				Scope:       fmt.Sprintf("单一目标：%s", changedTarget.Name),
				LikelyLayer: "L7 目标服务或特定路径",
				Confidence:  conf,
				Title:       fmt.Sprintf("单一目标不可达：%s", changedTarget.Name),
				Summary:     fmt.Sprintf("仅 %s (%s) 连续 %d 周期不可达，其他对照目标正常，优先判断为目标服务异常、访问受限或特定路径问题，不判定为家庭宽带故障。", changedTarget.Name, changedTarget.Address, st.downStreak),
				Evidence: []string{
					fmt.Sprintf("目标地址: %s (%s)", changedTarget.Address, changedTarget.ProbeType),
					fmt.Sprintf("连续失败周期: %d，最近错误: %s", st.downStreak, st.lastError),
				},
				CounterEvidence: cev,
				TroubleshootingSteps: []string{
					"对该目标执行一次 MTR 路由追踪，确认是中途阻断还是目标服务器拒绝响应",
					"如该站点禁 Ping 或存在反自动化策略，可在「探测目标」切换为 TCP/HEAD 探测或停用",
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
		existing.TroubleshootingSteps = candidate.TroubleshootingSteps
		existing.Confidence = candidate.Confidence
		existing.AffectedTargetIDs = candidate.AffectedTargetIDs
		existing.DurationSec = max((time.Now().UnixMilli()-existing.StartedAt)/1000, 1)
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
