package snmp

import (
	"math"
	"strings"
)

const (
	counter32Max    = uint64(1) << 32
	maxPlausibleBps = 100_000_000_000.0 // 100 Gbps sanity ceiling for home network interfaces
)

// InterfaceCounterState tracks previous raw counter readings keyed by stable (device_id, if_name).
type InterfaceCounterState struct {
	TS        int64
	UptimeSec int64
	IfIndex   int
	SpeedMbps uint64
	InOctets  uint64
	OutOctets uint64
	Is64Bit   bool
	OperState string
}

// ComputeInterfaceDelta calculates accurate Rx/Tx Mbps while handling:
// 1. Device reboot (sysUpTime decrease)
// 2. 32-bit counter wraparound
// 3. Counter zero/reset
// 4. Interface ifIndex change
// 5. Interface negotiated speed change
func ComputeInterfaceDelta(prev *InterfaceCounterState, cur InterfaceCounterState) (rxMbps, txMbps float64, event string) {
	if prev == nil || prev.TS <= 0 || cur.TS <= prev.TS {
		return 0, 0, ""
	}
	dtSec := float64(cur.TS-prev.TS) / 1000.0
	if dtSec < 0.2 {
		return 0, 0, ""
	}

	// 1. Device reboot detection via sysUpTime rollback
	if prev.UptimeSec > 0 && cur.UptimeSec > 0 && cur.UptimeSec+5 < prev.UptimeSec {
		return 0, 0, "reboot_reset"
	}

	var events []string
	if prev.IfIndex > 0 && cur.IfIndex > 0 && prev.IfIndex != cur.IfIndex {
		events = append(events, "index_changed")
	}
	if prev.SpeedMbps > 0 && cur.SpeedMbps > 0 && prev.SpeedMbps != cur.SpeedMbps {
		events = append(events, "speed_changed")
	}

	calcOctetDelta := func(oldV, newV uint64, is64 bool) (uint64, string) {
		if newV >= oldV {
			return newV - oldV, ""
		}
		// Counter went backwards while uptime did NOT decrease:
		if !is64 && oldV < counter32Max && newV < counter32Max {
			// Standard 32-bit counter wraparound
			return (counter32Max - oldV) + newV, "wrap_handled"
		}
		// 64-bit counter wrap is practically unreachable in normal home uptime; treat as counter clear/reset
		return 0, "counter_reset"
	}

	inDelta, inEv := calcOctetDelta(prev.InOctets, cur.InOctets, cur.Is64Bit && prev.Is64Bit)
	outDelta, outEv := calcOctetDelta(prev.OutOctets, cur.OutOctets, cur.Is64Bit && prev.Is64Bit)
	if inEv != "" {
		events = append(events, inEv)
	}
	if outEv != "" && outEv != inEv {
		events = append(events, outEv)
	}

	rxBps := float64(inDelta) * 8.0 / dtSec
	txBps := float64(outDelta) * 8.0 / dtSec

	// Guard against implausible spike from sudden interface re-creation or counter glitch
	limitBps := maxPlausibleBps
	if cur.SpeedMbps > 0 {
		// Allow slight burst headroom (1.5x negotiated speed)
		spLimit := float64(cur.SpeedMbps) * 1_000_000.0 * 1.5
		if spLimit > 10_000_000 && spLimit < limitBps {
			limitBps = spLimit
		}
	}
	if rxBps > limitBps {
		rxBps = 0
		events = append(events, "spike_clamped")
	}
	if txBps > limitBps {
		txBps = 0
		events = append(events, "spike_clamped")
	}

	rxMbps = math.Round((rxBps/1_000_000.0)*100) / 100
	txMbps = math.Round((txBps/1_000_000.0)*100) / 100
	return rxMbps, txMbps, strings.Join(dedupStrings(events), ",")
}

// ClassifyInterfaceRole determines whether an interface is WAN, LAN, or other,
// supporting standard routers as well as OpenWrt / iStoreOS naming conventions.
func ClassifyInterfaceRole(ifName, explicitWAN, deviceType string) string {
	n := strings.ToLower(strings.TrimSpace(ifName))
	if explicitWAN != "" && strings.EqualFold(strings.TrimSpace(explicitWAN), strings.TrimSpace(ifName)) {
		return "wan"
	}
	if n == "" || n == "lo" || strings.HasPrefix(n, "docker") || strings.HasPrefix(n, "veth") || strings.HasPrefix(n, "tailscale") {
		return "other"
	}
	// OpenWrt / iStoreOS & common router WAN interface names
	if n == "wan" || n == "wan0" || n == "pppoe-wan" || strings.HasPrefix(n, "pppoe") ||
		strings.Contains(n, "wan") || n == "igb0" || n == "eth0.2" {
		return "wan"
	}
	if n == "br-lan" || n == "lan" || strings.HasPrefix(n, "lan") || strings.HasPrefix(n, "br0") ||
		strings.HasPrefix(n, "wlan") || strings.HasPrefix(n, "phy") || strings.HasPrefix(n, "rax") {
		return "lan"
	}
	if (deviceType == "openwrt" || deviceType == "istoreos") && n == "eth0" {
		return "wan"
	}
	if strings.HasPrefix(n, "eth") || strings.HasPrefix(n, "enp") || strings.HasPrefix(n, "ge-") || strings.HasPrefix(n, "gigabitethernet") {
		return "lan"
	}
	return "other"
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
