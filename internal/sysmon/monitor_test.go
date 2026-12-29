package sysmon

import (
	"path/filepath"
	"testing"

	"homenet-monitor/internal/store/sqlite"
)

func TestLatestPreventsMicroWindowCPUSpike(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "sys.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mon := NewMonitor(st, dir, nil)
	first := mon.Latest()
	if first.TS == 0 {
		t.Fatal("expected initial snapshot timestamp")
	}
	// Rapid consecutive Latest() calls (like concurrent probe completions) must return cached snapshot
	// and never compute sub-millisecond getrusage spikes >100%.
	for i := 0; i < 20; i++ {
		sm := mon.Latest()
		if sm.TS != first.TS {
			t.Fatalf("expected cached snapshot within 5s window, got new TS %d vs %d", sm.TS, first.TS)
		}
		if sm.CPUPct > 100.0 || sm.CPUPct < 0 {
			t.Fatalf("CPU pct out of valid 0..100 range: %.2f", sm.CPUPct)
		}
	}
}
