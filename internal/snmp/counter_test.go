package snmp

import (
	"strings"
	"testing"
)

func TestCounterDeltaEdgeCases(t *testing.T) {
	// 1. Normal 64-bit delta: 125MB over 10s = 100 Mbps
	prev := &InterfaceCounterState{
		TS: 10000, UptimeSec: 1000, IfIndex: 2, SpeedMbps: 1000,
		InOctets: 1_000_000, OutOctets: 500_000, Is64Bit: true,
	}
	cur := InterfaceCounterState{
		TS: 20000, UptimeSec: 1010, IfIndex: 2, SpeedMbps: 1000,
		InOctets: 1_000_000 + 125_000_000, OutOctets: 500_000 + 25_000_000, Is64Bit: true,
	}
	rx, tx, ev := ComputeInterfaceDelta(prev, cur)
	if rx != 100.0 || tx != 20.0 || ev != "" {
		t.Fatalf("expected 100/20 Mbps no event, got rx=%.2f tx=%.2f ev=%q", rx, tx, ev)
	}

	// 2. Device reboot (sysUpTime rollback) -> must reset to 0 and tag reboot_reset
	rebootCur := InterfaceCounterState{
		TS: 30000, UptimeSec: 12, IfIndex: 2, SpeedMbps: 1000,
		InOctets: 5000, OutOctets: 2000, Is64Bit: true,
	}
	rx, tx, ev = ComputeInterfaceDelta(prev, rebootCur)
	if rx != 0 || tx != 0 || ev != "reboot_reset" {
		t.Fatalf("expected reboot_reset with 0 rates, got rx=%.2f tx=%.2f ev=%q", rx, tx, ev)
	}

	// 3. 32-bit counter wraparound
	prev32 := &InterfaceCounterState{
		TS: 10000, UptimeSec: 5000, IfIndex: 3, SpeedMbps: 1000,
		InOctets: counter32Max - 1_000_000, OutOctets: 100_000, Is64Bit: false,
	}
	cur32 := InterfaceCounterState{
		TS: 20000, UptimeSec: 5010, IfIndex: 3, SpeedMbps: 1000,
		InOctets: 11_500_000, OutOctets: 100_000 + 1_250_000, Is64Bit: false,
	}
	// Wrapped inDelta = 12,500,000 bytes / 10s = 10 Mbps
	rx, tx, ev = ComputeInterfaceDelta(prev32, cur32)
	if rx != 10.0 || tx != 1.0 || !strings.Contains(ev, "wrap_handled") {
		t.Fatalf("expected 10/1 Mbps with wrap_handled, got rx=%.2f tx=%.2f ev=%q", rx, tx, ev)
	}

	// 4. Interface index change + negotiated speed change
	idxCur := InterfaceCounterState{
		TS: 20000, UptimeSec: 1010, IfIndex: 7, SpeedMbps: 2500,
		InOctets: 1_000_000 + 12_500_000, OutOctets: 500_000, Is64Bit: true,
	}
	rx, _, ev = ComputeInterfaceDelta(prev, idxCur)
	if rx != 10.0 || !strings.Contains(ev, "index_changed") || !strings.Contains(ev, "speed_changed") {
		t.Fatalf("expected index_changed & speed_changed, got rx=%.2f ev=%q", rx, ev)
	}

	// 5. OpenWrt / iStoreOS interface classification
	if ClassifyInterfaceRole("pppoe-wan", "", "openwrt") != "wan" {
		t.Fatal("expected pppoe-wan to be classified as wan")
	}
	if ClassifyInterfaceRole("br-lan", "", "openwrt") != "lan" {
		t.Fatal("expected br-lan to be classified as lan")
	}
	if ClassifyInterfaceRole("eth2", "eth2", "generic") != "wan" {
		t.Fatal("expected explicit WAN interface override to win")
	}
}
