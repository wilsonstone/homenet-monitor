package publicip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/notify"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/store"
)

const SettingKeyPublicIPConfig = "public_ip_config"

// WANIPProvider supplies router WAN IP (e.g., from SNMP IP-MIB) for CGNAT comparison.
type WANIPProvider interface {
	CurrentWANIP() string
}

type Monitor struct {
	st          store.Store
	notifier    *notify.Manager
	wanProvider WANIPProvider
	onUpdate    func(rec model.PublicIPRecord)

	mu       sync.RWMutex
	cfg      model.PublicIPConfig
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func NewMonitor(st store.Store, notifier *notify.Manager, onUpdate func(model.PublicIPRecord)) *Monitor {
	m := &Monitor{
		st:       st,
		notifier: notifier,
		onUpdate: onUpdate,
		cfg:      model.DefaultPublicIPConfig(),
		stopCh:   make(chan struct{}),
	}
	m.loadConfig(context.Background())
	return m
}

func (m *Monitor) SetWANIPProvider(p WANIPProvider) {
	m.mu.Lock()
	m.wanProvider = p
	m.mu.Unlock()
}

func (m *Monitor) loadConfig(ctx context.Context) {
	raw, _, ok, err := m.st.GetSetting(ctx, SettingKeyPublicIPConfig)
	if err != nil || !ok || raw == "" {
		return
	}
	var c model.PublicIPConfig
	if json.Unmarshal([]byte(raw), &c) == nil {
		if c.IntervalMin < 5 {
			c.IntervalMin = 15
		}
		m.mu.Lock()
		m.cfg = c
		m.mu.Unlock()
	}
}

func (m *Monitor) GetConfig() model.PublicIPConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *Monitor) SaveConfig(ctx context.Context, c model.PublicIPConfig) (model.PublicIPConfig, error) {
	if c.IntervalMin < 5 {
		c.IntervalMin = 5
	}
	if c.IntervalMin > 1440 {
		c.IntervalMin = 1440
	}
	validateURLs := func(list []string) ([]string, error) {
		out := make([]string, 0, len(list))
		for _, raw := range list {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, fmt.Errorf("非法的公网 IP 查询地址: %s", raw)
			}
			out = append(out, raw)
		}
		return out, nil
	}
	var err error
	if c.IPv4Endpoints, err = validateURLs(c.IPv4Endpoints); err != nil {
		return model.PublicIPConfig{}, err
	}
	if c.IPv6Endpoints, err = validateURLs(c.IPv6Endpoints); err != nil {
		return model.PublicIPConfig{}, err
	}
	c.ManualWANIP = strings.TrimSpace(c.ManualWANIP)
	if c.ManualWANIP != "" && net.ParseIP(c.ManualWANIP) == nil {
		return model.PublicIPConfig{}, errors.New("手动填写的路由器 WAN IP 格式无效")
	}

	raw, _ := json.Marshal(c)
	if err := m.st.SetSetting(ctx, SettingKeyPublicIPConfig, string(raw), false); err != nil {
		return model.PublicIPConfig{}, err
	}
	m.mu.Lock()
	m.cfg = c
	m.mu.Unlock()
	return c, nil
}

func (m *Monitor) Start() {
	m.wg.Add(1)
	go m.loop()
}

func (m *Monitor) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.wg.Wait()
	})
}

func (m *Monitor) loop() {
	defer m.wg.Done()
	// Initial delayed check (12s after start) so startup stays instant
	timer := time.NewTimer(12 * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-timer.C:
			cfg := m.GetConfig()
			if cfg.Enabled {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				_, _ = m.CheckNow(ctx)
				cancel()
			}
			interval := time.Duration(max(cfg.IntervalMin, 5)) * time.Minute
			timer.Reset(interval)
		}
	}
}

// CheckNow queries configured external IP endpoints, enriches offline ASN/ISP/Geo,
// evaluates CGNAT status against router WAN IP, persists history, and fires public_ip_change alert if changed.
func (m *Monitor) CheckNow(ctx context.Context) (model.PublicIPRecord, error) {
	cfg := m.GetConfig()
	if !cfg.Enabled {
		return model.PublicIPRecord{}, errors.New("公网 IP 外部查询服务已关闭，如需监测请在设置中显式开启")
	}

	var sources []string
	ipv4, src4 := queryIP(ctx, cfg.IPv4Endpoints, "tcp4")
	if src4 != "" {
		sources = append(sources, "IPv4:"+src4)
	}
	ipv6, src6 := queryIP(ctx, cfg.IPv6Endpoints, "tcp6")
	if src6 != "" {
		sources = append(sources, "IPv6:"+src6)
	}

	if ipv4 == "" && ipv6 == "" {
		return model.PublicIPRecord{}, errors.New("无法从已配置的外部查询服务获取公网 IPv4/IPv6（可能当前断网或查询节点不可达）")
	}

	// Offline ASN / ISP / Geo enrichment
	lookupTarget := ipv4
	if lookupTarget == "" {
		lookupTarget = ipv6
	}
	asnInfo := probe.LookupOfflineASN(lookupTarget)
	asn, isp, geo := asnInfo.ASN, asnInfo.ISP, asnInfo.Geo

	// Router WAN IP for CGNAT evaluation
	routerWAN := cfg.ManualWANIP
	if routerWAN == "" {
		m.mu.RLock()
		wp := m.wanProvider
		m.mu.RUnlock()
		if wp != nil {
			routerWAN = wp.CurrentWANIP()
		}
	}
	cgnatStatus, cgnatReason := DetectCGNAT(routerWAN, ipv4)

	prev, _ := m.st.LatestPublicIPRecord(ctx)
	v4Changed := prev != nil && prev.IPv4 != "" && ipv4 != "" && prev.IPv4 != ipv4
	v6Changed := prev != nil && prev.IPv6 != "" && ipv6 != "" && prev.IPv6 != ipv6

	rec := model.PublicIPRecord{
		TS:           time.Now().UnixMilli(),
		IPv4:         ipv4,
		IPv6:         ipv6,
		ASN:          asn,
		ISP:          isp,
		Geo:          geo,
		RouterWANIP:  routerWAN,
		CGNATStatus:  cgnatStatus,
		CGNATReason:  cgnatReason,
		IPv4Changed:  v4Changed,
		IPv6Changed:  v6Changed,
		QuerySources: strings.Join(sources, ", "),
	}

	// Persist first record, any IP/CGNAT change, or periodic snapshot (>= 6h since last)
	shouldPersist := prev == nil || v4Changed || v6Changed || prev.CGNATStatus != cgnatStatus || (rec.TS-prev.TS) >= 6*3600_000
	if shouldPersist {
		_ = m.st.InsertPublicIPRecord(ctx, &rec)
	}
	if m.onUpdate != nil {
		m.onUpdate(rec)
	}

	if m.notifier != nil && (v4Changed || v6Changed) {
		var parts []string
		if v4Changed {
			parts = append(parts, fmt.Sprintf("IPv4: %s → %s", prev.IPv4, ipv4))
		}
		if v6Changed {
			parts = append(parts, fmt.Sprintf("IPv6: %s → %s", prev.IPv6, ipv6))
		}
		code := fmt.Sprintf("PUBIP-%s", time.Now().Format("20060102-150405"))
		m.notifier.NotifyRuleEvent(ctx, "public_ip_change", code, "info",
			"家庭宽带公网 IP 地址发生变化",
			strings.Join(parts, "\n")+fmt.Sprintf("\n归属: %s %s (%s)\nCGNAT 判断: %s", asn, isp, geo, cgnatReason),
			false,
		)
	}
	return rec, nil
}

// DetectCGNAT compares router WAN IP against observed external Public IPv4.
// Strictly reports "unconfirmed" when router WAN IP cannot be read.
func DetectCGNAT(routerWANIP, publicIPv4 string) (status, reason string) {
	wan := net.ParseIP(strings.TrimSpace(routerWANIP))
	pub := net.ParseIP(strings.TrimSpace(publicIPv4))
	if wan == nil || wan.To4() == nil {
		return "unconfirmed", "无法读取路由器 WAN 口 IPv4 地址（未配置 SNMP 且未手动填写 WAN IP），无法确认是否存在 CGNAT"
	}
	if pub == nil || pub.To4() == nil {
		return "unconfirmed", "尚未获取到公网 IPv4 地址，无法进行 WAN 对照判断"
	}
	if wan.Equal(pub) {
		return "public_direct", fmt.Sprintf("路由器 WAN 口地址 (%s) 与外部观测公网 IPv4 一致，当前为公网直连 IPv4", wan.String())
	}
	_, cgnatNet, _ := net.ParseCIDR("100.64.0.0/10")
	if cgnatNet.Contains(wan) {
		return "suspected_cgnat", fmt.Sprintf("疑似运营商 CGNAT：路由器 WAN 口地址 (%s) 属于 RFC 6598 共享地址段 100.64.0.0/10，且与外部公网 IP (%s) 不同", wan.String(), pub.String())
	}
	if wan.IsPrivate() {
		return "double_nat_or_cgnat", fmt.Sprintf("路由器 WAN 口为私网地址 (%s)，与外部公网 IP (%s) 不一致，疑似光猫路由模式（二级 NAT）或运营商 CGNAT", wan.String(), pub.String())
	}
	return "suspected_cgnat", fmt.Sprintf("路由器 WAN 口地址 (%s) 与外部观测公网 IP (%s) 不一致，疑似存在上层 NAT / 透明代理 / CGNAT", wan.String(), pub.String())
}

func queryIP(ctx context.Context, endpoints []string, network string) (ipStr, sourceHost string) {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "HomeNet-Monitor/0.3")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		cand := strings.TrimSpace(string(body))
		parsed := net.ParseIP(cand)
		if parsed == nil {
			continue
		}
		if network == "tcp4" && parsed.To4() == nil {
			continue
		}
		if network == "tcp6" && parsed.To4() != nil {
			continue
		}
		u, _ := url.Parse(ep)
		host := ep
		if u != nil && u.Host != "" {
			host = u.Host
		}
		return parsed.String(), host
	}
	return "", ""
}
