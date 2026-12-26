package snmp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"homenet-monitor/internal/crypto"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/notify"
	"homenet-monitor/internal/store"
)

const (
	oidSysDescr        = ".1.3.6.1.2.1.1.1.0"
	oidSysUpTime       = ".1.3.6.1.2.1.1.3.0"
	oidSysName         = ".1.3.6.1.2.1.1.5.0"
	oidIfDescr         = ".1.3.6.1.2.1.2.2.1.2"
	oidIfSpeed         = ".1.3.6.1.2.1.2.2.1.5"
	oidIfOperStatus    = ".1.3.6.1.2.1.2.2.1.8"
	oidIfInOctets      = ".1.3.6.1.2.1.2.2.1.10"
	oidIfInDiscards    = ".1.3.6.1.2.1.2.2.1.13"
	oidIfInErrors      = ".1.3.6.1.2.1.2.2.1.14"
	oidIfOutOctets     = ".1.3.6.1.2.1.2.2.1.16"
	oidIfOutDiscards   = ".1.3.6.1.2.1.2.2.1.19"
	oidIfOutErrors     = ".1.3.6.1.2.1.2.2.1.20"
	oidIfName          = ".1.3.6.1.2.1.31.1.1.1.1"
	oidIfHCInOctets    = ".1.3.6.1.2.1.31.1.1.1.6"
	oidIfHCOutOctets   = ".1.3.6.1.2.1.31.1.1.1.10"
	oidIfHighSpeed     = ".1.3.6.1.2.1.31.1.1.1.15"
	oidHrProcessorLoad = ".1.3.6.1.2.1.25.3.3.1.2"
	oidHrStorageDescr  = ".1.3.6.1.2.1.25.2.3.1.3"
	oidHrStorageSize   = ".1.3.6.1.2.1.25.2.3.1.5"
	oidHrStorageUsed   = ".1.3.6.1.2.1.25.2.3.1.6"
	oidUcdMemTotalReal = ".1.3.6.1.4.1.2021.4.5.0" // OpenWrt / Linux snmpd fallback
	oidUcdMemAvailReal = ".1.3.6.1.4.1.2021.4.6.0"
	oidUcdMemCached    = ".1.3.6.1.4.1.2021.4.15.0"
	oidUcdMemBuffer    = ".1.3.6.1.4.1.2021.4.14.0"
	oidIPAdEntIfIndex  = ".1.3.6.1.2.1.4.20.1.2"
)

var validSNMPHostRe = regexp.MustCompile(`^[a-zA-Z0-9._:\-\[\]]{1,253}$`)

// Collector polls configured read-only SNMP v2c/v3 devices (routers, switches, OpenWrt/iStoreOS).
// Works gracefully with zero devices configured.
type Collector struct {
	st       store.Store
	box      *crypto.Box
	notifier *notify.Manager
	onSample func(deviceID int64, dev model.SNMPDeviceSample, ifaces []model.SNMPInterfaceSample)

	mu            sync.RWMutex
	counterStates map[string]InterfaceCounterState // key: "devID:ifName"
	lastWANRx     float64
	lastWANTx     float64
	lastWANIP     string
	lastWANTS     int64
	lastWANStatus string

	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func NewCollector(st store.Store, box *crypto.Box, notifier *notify.Manager, onSample func(int64, model.SNMPDeviceSample, []model.SNMPInterfaceSample)) *Collector {
	return &Collector{
		st:            st,
		box:           box,
		notifier:      notifier,
		onSample:      onSample,
		counterStates: make(map[string]InterfaceCounterState),
		stopCh:        make(chan struct{}),
	}
}

func (c *Collector) Start() {
	c.wg.Add(1)
	go c.loop()
}

func (c *Collector) Stop() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
		c.wg.Wait()
	})
}

// CurrentWANMbps implements speedtest.WANLoadProvider.
func (c *Collector) CurrentWANMbps() (rxMbps float64, txMbps float64, ok bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastWANTS == 0 || time.Now().UnixMilli()-c.lastWANTS > 120_000 {
		return 0, 0, false
	}
	return c.lastWANRx, c.lastWANTx, true
}

// CurrentWANIP returns the latest WAN IP discovered from SNMP IP-MIB, if any.
func (c *Collector) CurrentWANIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastWANIP
}

func (c *Collector) loop() {
	defer c.wg.Done()
	// Poll shortly after boot, then tick every 5s checking each device's poll interval
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	lastRun := make(map[int64]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			devs, err := c.st.ListSNMPDevices(ctx)
			cancel()
			if err != nil || len(devs) == 0 {
				continue
			}
			for _, d := range devs {
				if !d.Enabled {
					continue
				}
				interval := time.Duration(max(d.PollIntervalS, 10)) * time.Second
				if prev, ok := lastRun[d.ID]; ok && now.Sub(prev) < interval {
					continue
				}
				lastRun[d.ID] = now
				go func(dev model.SNMPDevice) {
					pCtx, pCancel := context.WithTimeout(context.Background(), 12*time.Second)
					defer pCancel()
					if _, _, err := c.PollDevice(pCtx, dev, true); err != nil {
						slog.Debug("snmp poll failed", "device", dev.Name, "err", err)
					}
				}(d)
			}
		}
	}
}

// --- CRUD with transparent AES-256-GCM credential encryption ---

func (c *Collector) ListDevicesMasked(ctx context.Context) ([]model.SNMPDevice, error) {
	list, err := c.st.ListSNMPDevices(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		maskDeviceSecrets(&list[i])
	}
	return list, nil
}

func maskDeviceSecrets(d *model.SNMPDevice) {
	if d.Community != "" {
		d.Community = "******"
	}
	if d.V3AuthPass != "" {
		d.V3AuthPass = "******"
	}
	if d.V3PrivPass != "" {
		d.V3PrivPass = "******"
	}
}

func (c *Collector) decryptDevice(d model.SNMPDevice) model.SNMPDevice {
	dec := func(s string) string {
		if s == "" {
			return ""
		}
		if pt, err := c.box.Decrypt(s); err == nil {
			return pt
		}
		return s
	}
	d.Community = dec(d.Community)
	d.V3AuthPass = dec(d.V3AuthPass)
	d.V3PrivPass = dec(d.V3PrivPass)
	return d
}

func (c *Collector) SaveDevice(ctx context.Context, d *model.SNMPDevice) error {
	d.Name = strings.TrimSpace(d.Name)
	d.Host = strings.TrimSpace(d.Host)
	d.Version = strings.ToLower(strings.TrimSpace(d.Version))
	d.DeviceType = strings.ToLower(strings.TrimSpace(d.DeviceType))
	if d.Name == "" || d.Host == "" {
		return errors.New("设备名称与地址不能为空")
	}
	if !validSNMPHostRe.MatchString(d.Host) {
		return errors.New("设备地址包含非法字符")
	}
	if d.Port <= 0 || d.Port > 65535 {
		d.Port = 161
	}
	if d.Version != "v2c" && d.Version != "v3" {
		d.Version = "v2c"
	}
	if d.DeviceType == "" {
		d.DeviceType = "router"
	}
	if d.PollIntervalS < 10 {
		d.PollIntervalS = 15
	}
	if d.PollIntervalS > 300 {
		d.PollIntervalS = 300
	}

	var existing *model.SNMPDevice
	if d.ID > 0 {
		existing, _ = c.st.GetSNMPDevice(ctx, d.ID)
	}

	encField := func(val, oldEnc string) (string, error) {
		val = strings.TrimSpace(val)
		if val == "******" && existing != nil {
			return oldEnc, nil
		}
		if val == "" {
			return "", nil
		}
		return c.box.Encrypt(val)
	}

	var err error
	oldComm, oldAuth, oldPriv := "", "", ""
	if existing != nil {
		oldComm, oldAuth, oldPriv = existing.Community, existing.V3AuthPass, existing.V3PrivPass
	}
	if d.Community, err = encField(d.Community, oldComm); err != nil {
		return err
	}
	if d.V3AuthPass, err = encField(d.V3AuthPass, oldAuth); err != nil {
		return err
	}
	if d.V3PrivPass, err = encField(d.V3PrivPass, oldPriv); err != nil {
		return err
	}

	if d.ID > 0 {
		return c.st.UpdateSNMPDevice(ctx, d)
	}
	return c.st.CreateSNMPDevice(ctx, d)
}

func (c *Collector) TestDevice(ctx context.Context, id int64) (model.SNMPDeviceSample, []model.SNMPInterfaceSample, error) {
	dev, err := c.st.GetSNMPDevice(ctx, id)
	if err != nil || dev == nil {
		return model.SNMPDeviceSample{}, nil, errors.New("SNMP 设备不存在")
	}
	return c.PollDevice(ctx, *dev, true)
}

func (c *Collector) buildClient(dev model.SNMPDevice) (*gosnmp.GoSNMP, error) {
	dec := c.decryptDevice(dev)
	g := &gosnmp.GoSNMP{
		Target:    dec.Host,
		Port:      uint16(dec.Port),
		Transport: "udp",
		Timeout:   3 * time.Second,
		Retries:   1,
		MaxOids:   gosnmp.MaxOids,
	}
	if dec.Version == "v3" {
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		switch dec.V3Security {
		case "noAuthNoPriv":
			g.MsgFlags = gosnmp.NoAuthNoPriv
		case "authNoPriv":
			g.MsgFlags = gosnmp.AuthNoPriv
		default:
			g.MsgFlags = gosnmp.AuthPriv
		}
		authProto := gosnmp.SHA
		switch strings.ToUpper(dec.V3AuthProto) {
		case "MD5":
			authProto = gosnmp.MD5
		case "SHA256":
			authProto = gosnmp.SHA256
		}
		privProto := gosnmp.AES
		switch strings.ToUpper(dec.V3PrivProto) {
		case "DES":
			privProto = gosnmp.DES
		case "AES256":
			privProto = gosnmp.AES256
		}
		g.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 dec.V3Username,
			AuthenticationProtocol:   authProto,
			AuthenticationPassphrase: dec.V3AuthPass,
			PrivacyProtocol:          privProto,
			PrivacyPassphrase:        dec.V3PrivPass,
		}
	} else {
		g.Version = gosnmp.Version2c
		comm := dec.Community
		if comm == "" {
			comm = "public"
		}
		g.Community = comm
	}
	if err := g.Connect(); err != nil {
		return nil, err
	}
	return g, nil
}

// PollDevice performs a full read-only SNMP collection cycle (64-bit IF-MIB::ifXTable preferred).
func (c *Collector) PollDevice(ctx context.Context, dev model.SNMPDevice, persist bool) (model.SNMPDeviceSample, []model.SNMPInterfaceSample, error) {
	nowMs := time.Now().UnixMilli()
	g, err := c.buildClient(dev)
	if err != nil {
		if persist && dev.ID > 0 {
			_ = c.st.UpdateSNMPDeviceStatus(ctx, dev.ID, "", "", nowMs, err.Error())
		}
		return model.SNMPDeviceSample{}, nil, fmt.Errorf("连接 SNMP 设备失败: %w", err)
	}
	defer g.Conn.Close()

	// 1. System scalars (sysDescr, sysName, sysUpTime)
	pkt, err := g.Get([]string{oidSysDescr, oidSysUpTime, oidSysName})
	if err != nil {
		if persist && dev.ID > 0 {
			_ = c.st.UpdateSNMPDeviceStatus(ctx, dev.ID, "", "", nowMs, err.Error())
		}
		return model.SNMPDeviceSample{}, nil, fmt.Errorf("SNMP Get 系统信息失败: %w", err)
	}

	var sysDescr, sysName string
	var uptimeSec int64
	for _, v := range pkt.Variables {
		switch v.Name {
		case oidSysDescr:
			sysDescr = pduString(v)
		case oidSysName:
			sysName = pduString(v)
		case oidSysUpTime:
			uptimeSec = int64(gosnmp.ToBigInt(v.Value).Int64()) / 100 // TimeTicks = 1/100s
		}
	}

	// OpenWrt / iStoreOS auto-adapter hint
	effDevType := dev.DeviceType
	lowerDescr := strings.ToLower(sysDescr)
	if strings.Contains(lowerDescr, "openwrt") || strings.Contains(lowerDescr, "istoreos") || strings.Contains(lowerDescr, "lede") {
		effDevType = "openwrt"
	}

	// 2. CPU & Memory (HOST-RESOURCES-MIB with OpenWrt UCD-SNMP-MIB fallback)
	cpuPct := pollCPU(g)
	memPct := pollMemory(g)

	// 3. Interface table: IF-MIB + IF-MIB::ifXTable (64-bit)
	ifNames := walkIndexedString(g, oidIfName)
	ifDescrs := walkIndexedString(g, oidIfDescr)
	ifOper := walkIndexedUint(g, oidIfOperStatus)
	ifHighSpeed := walkIndexedUint(g, oidIfHighSpeed)
	ifSpeed32 := walkIndexedUint(g, oidIfSpeed)
	ifHCIn := walkIndexedUint(g, oidIfHCInOctets)
	ifHCOut := walkIndexedUint(g, oidIfHCOutOctets)
	ifIn32 := walkIndexedUint(g, oidIfInOctets)
	ifOut32 := walkIndexedUint(g, oidIfOutOctets)
	ifInErr := walkIndexedUint(g, oidIfInErrors)
	ifOutErr := walkIndexedUint(g, oidIfOutErrors)
	ifInDisc := walkIndexedUint(g, oidIfInDiscards)
	ifOutDisc := walkIndexedUint(g, oidIfOutDiscards)

	// Map IPv4 addresses to ifIndex for WAN IP discovery (for CGNAT verification!)
	ipByIfIndex := walkIPAdEntIfIndex(g)

	indices := make(map[int]bool)
	for idx := range ifNames {
		indices[idx] = true
	}
	for idx := range ifDescrs {
		indices[idx] = true
	}

	var wanIP string
	var samples []model.SNMPInterfaceSample
	var wanRx, wanTx float64
	var wanFound bool
	var wanOper string

	for idx := range indices {
		name := ifNames[idx]
		if name == "" {
			name = ifDescrs[idx]
		}
		if name == "" {
			continue
		}
		role := ClassifyInterfaceRole(name, dev.WANInterface, effDevType)
		operStr := "unknown"
		if st, ok := ifOper[idx]; ok {
			if st == 1 {
				operStr = "up"
			} else if st == 2 {
				operStr = "down"
			}
		}

		speedMbps := ifHighSpeed[idx]
		if speedMbps == 0 && ifSpeed32[idx] > 0 {
			speedMbps = ifSpeed32[idx] / 1_000_000
		}

		var inOct, outOct uint64
		is64 := false
		if v, ok := ifHCIn[idx]; ok {
			inOct = v
			outOct = ifHCOut[idx]
			is64 = true
		} else {
			inOct = ifIn32[idx]
			outOct = ifOut32[idx]
		}

		curState := InterfaceCounterState{
			TS:        nowMs,
			UptimeSec: uptimeSec,
			IfIndex:   idx,
			SpeedMbps: speedMbps,
			InOctets:  inOct,
			OutOctets: outOct,
			Is64Bit:   is64,
			OperState: operStr,
		}

		stateKey := fmt.Sprintf("%d:%s", dev.ID, name)
		c.mu.Lock()
		var prevPtr *InterfaceCounterState
		if p, ok := c.counterStates[stateKey]; ok {
			cp := p
			prevPtr = &cp
		}
		rxMbps, txMbps, counterEv := ComputeInterfaceDelta(prevPtr, curState)
		c.counterStates[stateKey] = curState
		c.mu.Unlock()

		sample := model.SNMPInterfaceSample{
			DeviceID:     dev.ID,
			TS:           nowMs,
			IfIndex:      idx,
			IfName:       name,
			Role:         role,
			OperStatus:   operStr,
			SpeedMbps:    speedMbps,
			InOctets:     inOct,
			OutOctets:    outOct,
			Is64Bit:      is64,
			RxMbps:       rxMbps,
			TxMbps:       txMbps,
			InErrors:     ifInErr[idx],
			OutErrors:    ifOutErr[idx],
			InDiscards:   ifInDisc[idx],
			OutDiscards:  ifOutDisc[idx],
			CounterEvent: counterEv,
		}
		samples = append(samples, sample)

		if role == "wan" {
			wanFound = true
			wanRx += rxMbps
			wanTx += txMbps
			if wanOper == "" || operStr == "up" {
				wanOper = operStr
			}
			if wanIP == "" && ipByIfIndex[idx] != "" {
				wanIP = ipByIfIndex[idx]
			}
		}
	}

	devSample := model.SNMPDeviceSample{
		DeviceID:  dev.ID,
		TS:        nowMs,
		CPUPct:    cpuPct,
		MemPct:    memPct,
		UptimeSec: uptimeSec,
		WANIP:     wanIP,
	}

	if persist && dev.ID > 0 {
		_ = c.st.UpdateSNMPDeviceStatus(ctx, dev.ID, sysDescr, sysName, nowMs, "")
		_ = c.st.InsertSNMPDeviceSample(ctx, &devSample)
		_ = c.st.InsertSNMPInterfaceSamples(ctx, samples)
	}

	if wanFound {
		c.mu.Lock()
		prevStatus := c.lastWANStatus
		c.lastWANRx = math.Round(wanRx*100) / 100
		c.lastWANTx = math.Round(wanTx*100) / 100
		c.lastWANTS = nowMs
		if wanIP != "" {
			c.lastWANIP = wanIP
		}
		c.lastWANStatus = wanOper
		c.mu.Unlock()

		// Trigger wan_down alert on transition to down, or recovery on up
		if c.notifier != nil {
			if prevStatus == "up" && wanOper == "down" {
				code := fmt.Sprintf("WAN-%s", time.Now().Format("20060102-150405"))
				c.notifier.NotifyRuleEvent(ctx, "wan_down", code, "critical",
					fmt.Sprintf("路由器 WAN 接口 Down（%s）", dev.Name),
					fmt.Sprintf("SNMP 监测到设备 %s (%s) 的 WAN 接口运行状态由 UP 变为 DOWN。", dev.Name, dev.Host), false)
			} else if prevStatus == "down" && wanOper == "up" {
				code := fmt.Sprintf("WAN-%s", time.Now().Format("20060102-150405"))
				c.notifier.NotifyRuleEvent(ctx, "wan_down", code, "info",
					fmt.Sprintf("[已恢复] 路由器 WAN 接口恢复 UP（%s）", dev.Name),
					fmt.Sprintf("SNMP 监测到设备 %s (%s) 的 WAN 接口已恢复 UP。", dev.Name, dev.Host), true)
			}
		}
	}

	if c.onSample != nil {
		c.onSample(dev.ID, devSample, samples)
	}
	return devSample, samples, nil
}

func pollCPU(g *gosnmp.GoSNMP) *float64 {
	vals := walkIndexedUint(g, oidHrProcessorLoad)
	if len(vals) == 0 {
		return nil
	}
	var sum uint64
	for _, v := range vals {
		sum += v
	}
	avg := math.Round((float64(sum)/float64(len(vals)))*10) / 10
	return &avg
}

func pollMemory(g *gosnmp.GoSNMP) *float64 {
	// First try UCD-SNMP-MIB (widely supported on OpenWrt/iStoreOS/Linux snmpd)
	if pkt, err := g.Get([]string{oidUcdMemTotalReal, oidUcdMemAvailReal, oidUcdMemCached, oidUcdMemBuffer}); err == nil && pkt != nil {
		var total, avail, cached, buf float64
		for _, v := range pkt.Variables {
			if v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance {
				continue
			}
			f := float64(gosnmp.ToBigInt(v.Value).Int64())
			switch v.Name {
			case oidUcdMemTotalReal:
				total = f
			case oidUcdMemAvailReal:
				avail = f
			case oidUcdMemCached:
				cached = f
			case oidUcdMemBuffer:
				buf = f
			}
		}
		if total > 0 {
			used := total - avail - cached - buf
			if used < 0 {
				used = total - avail
			}
			pct := math.Round((used/total)*1000) / 10
			return &pct
		}
	}
	// Fallback: HOST-RESOURCES-MIB hrStorageTable ("Physical memory")
	descrs := walkIndexedString(g, oidHrStorageDescr)
	sizes := walkIndexedUint(g, oidHrStorageSize)
	useds := walkIndexedUint(g, oidHrStorageUsed)
	for idx, d := range descrs {
		ld := strings.ToLower(d)
		if strings.Contains(ld, "physical memory") || strings.Contains(ld, "real memory") || ld == "ram" {
			if sz := sizes[idx]; sz > 0 {
				pct := math.Round((float64(useds[idx])/float64(sz))*1000) / 10
				return &pct
			}
		}
	}
	return nil
}

func pduString(v gosnmp.SnmpPDU) string {
	switch val := v.Value.(type) {
	case []byte:
		return strings.TrimSpace(string(val))
	case string:
		return strings.TrimSpace(val)
	default:
		if v.Value == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprintf("%v", v.Value))
	}
}

func walkIndexedString(g *gosnmp.GoSNMP, rootOID string) map[int]string {
	out := make(map[int]string)
	_ = g.BulkWalk(rootOID, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := oidLastInt(pdu.Name); ok {
			out[idx] = pduString(pdu)
		}
		return nil
	})
	return out
}

func walkIndexedUint(g *gosnmp.GoSNMP, rootOID string) map[int]uint64 {
	out := make(map[int]uint64)
	_ = g.BulkWalk(rootOID, func(pdu gosnmp.SnmpPDU) error {
		if pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance {
			return nil
		}
		if idx, ok := oidLastInt(pdu.Name); ok {
			bi := gosnmp.ToBigInt(pdu.Value)
			if bi != nil && bi.Sign() >= 0 {
				out[idx] = bi.Uint64()
			}
		}
		return nil
	})
	return out
}

func walkIPAdEntIfIndex(g *gosnmp.GoSNMP) map[int]string {
	out := make(map[int]string)
	prefix := oidIPAdEntIfIndex + "."
	_ = g.BulkWalk(oidIPAdEntIfIndex, func(pdu gosnmp.SnmpPDU) error {
		if !strings.HasPrefix(pdu.Name, prefix) {
			return nil
		}
		ipStr := strings.TrimPrefix(pdu.Name, prefix)
		if net.ParseIP(ipStr) == nil || strings.HasPrefix(ipStr, "127.") {
			return nil
		}
		bi := gosnmp.ToBigInt(pdu.Value)
		if bi != nil && bi.Int64() > 0 {
			out[int(bi.Int64())] = ipStr
		}
		return nil
	})
	return out
}

func oidLastInt(oid string) (int, bool) {
	i := strings.LastIndexByte(oid, '.')
	if i < 0 || i+1 >= len(oid) {
		return 0, false
	}
	n, err := strconv.Atoi(oid[i+1:])
	return n, err == nil
}
