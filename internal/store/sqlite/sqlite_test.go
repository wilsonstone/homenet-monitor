package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"homenet-monitor/internal/model"
)

func TestSQLitePersistenceAndRetentionAndBackup(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}

	ctx := context.Background()
	tgt := &model.Target{
		Name:             "阿里DNS",
		GroupName:        "国内公共DNS",
		ProbeType:        "icmp",
		Address:          "223.5.5.5",
		IPVersion:        "ipv4",
		IntervalSec:      10,
		TimeoutMs:        2000,
		PacketCount:      5,
		PacketIntervalMs: 200,
		Enabled:          true,
		IsCore:           true,
	}
	if err := st.CreateTarget(ctx, tgt); err != nil {
		t.Fatalf("create target: %v", err)
	}

	nowMs := time.Now().UnixMilli()
	oldMs := nowMs - int64(10*24*time.Hour/time.Millisecond)
	rtt1, rtt2 := 12.5, 15.0
	err = st.WriteICMPBatch(ctx, []model.ICMPMetric{
		{TargetID: tgt.ID, TS: oldMs, IPVersion: "ipv4", Sent: 5, Received: 5, LossRate: 0, AvgRTT: &rtt1, MedianRTT: &rtt1, RTTSamples: []float64{12, 12.5, 13}},
		{TargetID: tgt.ID, TS: nowMs, IPVersion: "ipv4", Sent: 5, Received: 5, LossRate: 0, AvgRTT: &rtt2, MedianRTT: &rtt2, RTTSamples: []float64{14, 15, 16}},
	})
	if err != nil {
		t.Fatalf("write icmp batch: %v", err)
	}

	// Prune older than 7 days -> should delete oldMs row, keep nowMs row
	del, err := st.PruneExpiredData(ctx, model.DefaultRetentionPolicy(), nowMs)
	if err != nil || del != 1 {
		t.Fatalf("expected 1 deleted expired row, got del=%d err=%v", del, err)
	}

	// Backup test
	bakPath := filepath.Join(dir, "backup.db")
	if err := st.BackupTo(ctx, bakPath); err != nil {
		t.Fatalf("backup failed: %v", err)
	}
	_ = st.Close()

	// Re-open (simulates service restart) and verify persistence
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer st2.Close()

	targets, err := st2.ListTargets(ctx)
	if err != nil || len(targets) != 1 || targets[0].Name != "阿里DNS" {
		t.Fatalf("target did not persist across restart: %+v err=%v", targets, err)
	}
	rows, err := st2.QueryICMPMetrics(ctx, tgt.ID, 0, nowMs+1000, 100)
	if err != nil || len(rows) != 1 || rows[0].TS != nowMs {
		t.Fatalf("expected 1 persisted recent metric row, got %+v err=%v", rows, err)
	}

	// Verify QueryICMPMetrics with limit returns the NEWEST rows in ascending chronological order
	var batch []model.ICMPMetric
	for i := 1; i <= 10; i++ {
		v := float64(i)
		batch = append(batch, model.ICMPMetric{
			TargetID: tgt.ID, TS: nowMs + int64(i*1000), IPVersion: "ipv4",
			Sent: 5, Received: 5, AvgRTT: &v, MedianRTT: &v, RTTSamples: []float64{v},
		})
	}
	if err := st2.WriteICMPBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	latest3, err := st2.QueryICMPMetrics(ctx, tgt.ID, nowMs, nowMs+20000, 3)
	if err != nil || len(latest3) != 3 {
		t.Fatalf("expected 3 newest rows, got %d err=%v", len(latest3), err)
	}
	if latest3[0].TS != nowMs+8000 || latest3[2].TS != nowMs+10000 {
		t.Fatalf("expected newest timestamps [+8s..+10s], got [%d..%d]", latest3[0].TS-nowMs, latest3[2].TS-nowMs)
	}
}
