package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homenet-monitor/internal/auth"
	"homenet-monitor/internal/config"
	"homenet-monitor/internal/crypto"
	"homenet-monitor/internal/events"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/retention"
	"homenet-monitor/internal/scheduler"
	"homenet-monitor/internal/store"
	"homenet-monitor/internal/store/sqlite"
	"homenet-monitor/internal/sysmon"
)

func TestAPIAuthAndTargetCRUDAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		ListenAddr:    "127.0.0.1:0",
		DataDir:       dir,
		DBPath:        filepath.Join(dir, "api.db"),
		BackupDir:     filepath.Join(dir, "backups"),
		TZ:            "Asia/Shanghai",
		MaxConcurrent: 10,
		BatchFlushSec: 1,
		BatchSize:     50,
		Version:       "test",
	}
	box, err := crypto.NewBox("test-secret-key", dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sse := NewSSEHub()
	authMgr := auth.NewManager(box.KeyBytes(), time.Hour)
	bw := store.NewBatchWriter(1, 50, st)
	defer bw.Close()
	eng := events.NewEngine(st, nil)
	sched := scheduler.New(st, bw, eng, 10, nil)
	defer sched.Stop()
	retMgr := retention.NewManager(st)
	sm := sysmon.NewMonitor(st, dir, sched)

	srv := NewServer(Dependencies{
		Config: cfg, Store: st, Auth: authMgr, Box: box,
		Sched: sched, Engine: eng, RetMgr: retMgr, SysMon: sm, SSE: sse,
	})
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	// 1. Unauthenticated request to protected endpoint must return 401
	resp, err := http.Get(ts.URL + "/api/v1/targets")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// 2. First-run setup
	setupBody := bytes.NewBufferString(`{"username":"admin","password":"TestPassword123!","apply_default_targets":false}`)
	resp, err = http.Post(ts.URL+"/api/v1/auth/setup", "application/json", setupBody)
	if err != nil {
		t.Fatal(err)
	}
	var setupRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&setupRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || setupRes.Token == "" {
		t.Fatalf("setup failed: status=%d token_len=%d", resp.StatusCode, len(setupRes.Token))
	}

	// 3. Reject invalid target with shell characters
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/targets",
		bytes.NewBufferString(`{"name":"bad","probe_type":"icmp","address":"8.8.8.8;id"}`))
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on command injection attempt, got %d", resp.StatusCode)
	}

	// 4. Create valid target and read overview
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/targets",
		bytes.NewBufferString(`{"name":"AliDNS","group_name":"国内公共DNS","probe_type":"icmp","address":"223.5.5.5","ip_version":"ipv4","enabled":false}`))
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 created, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/overview?range=1h", nil)
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 overview, got %d", resp.StatusCode)
	}

	// 4b. Seed a probe_self incident -> must NOT count toward today_incidents or today_outage_sec
	_ = st.CreateIncident(context.Background(), &model.Incident{
		EventCode:   "INC-SELF-TEST",
		Status:      "resolved",
		Severity:    "warning",
		FaultType:   "probe_self",
		LikelyLayer: "L1 Linux 探针自身",
		Title:       "探针自身异常",
		StartedAt:   time.Now().UnixMilli() - 5000,
		DurationSec: 10,
	})

	// Unauthenticated /api/v1/public/overview returns aggregate status & explainable health score only
	pubResp, err := http.Get(ts.URL + "/api/v1/public/overview?range=1h")
	if err != nil {
		t.Fatal(err)
	}
	var pubBody map[string]any
	_ = json.NewDecoder(pubResp.Body).Decode(&pubBody)
	pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusOK || pubBody["public_mode"] != true {
		t.Fatalf("expected 200 public overview, got status=%d body=%+v", pubResp.StatusCode, pubBody)
	}
	kpisMap, hasKpis := pubBody["kpis"].(map[string]any)
	if !hasKpis {
		t.Fatalf("public overview missing kpis: %+v", pubBody)
	}
	if kpisMap["today_incidents"] != float64(0) || kpisMap["today_outage_sec"] != float64(0) {
		t.Fatalf("expected probe_self excluded from today_incidents/today_outage_sec, got %+v", kpisMap)
	}
	if _, hasHS := pubBody["health_score"]; !hasHS {
		t.Fatalf("public overview missing health_score: %+v", pubBody)
	}
	for _, forbidden := range []string{"recent_incidents", "dns_ranking", "trend", "region_comparison"} {
		if _, leaked := pubBody[forbidden]; leaked {
			t.Fatalf("public overview must not expose %q", forbidden)
		}
	}
	// Protected /api/v1/overview must still reject unauthenticated requests
	unauthOv, err := http.Get(ts.URL + "/api/v1/overview?range=1h")
	if err != nil {
		t.Fatal(err)
	}
	unauthOv.Body.Close()
	if unauthOv.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on protected /api/v1/overview without auth, got %d", unauthOv.StatusCode)
	}

	// 5. CSV Formula Injection neutralization
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/targets",
		bytes.NewBufferString(`{"name":"=CMD|' /C calc'!A0","group_name":"自定义目标","probe_type":"icmp","address":"1.1.1.1","enabled":false}`))
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/targets/export.csv", nil)
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	csvBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(csvBytes), "'=CMD|") {
		t.Fatalf("expected CSV formula cell to be neutralized with leading quote, got: %s", string(csvBytes))
	}

	// 6. Long-range (30d) rollup fallback when raw data is absent
	oldBucket := time.Now().Add(-15 * 24 * time.Hour).UnixMilli()
	avgV, p95V, minV, maxV, medV := 22.5, 35.0, 18.0, 40.0, 21.0
	if err := st.UpsertRollups(context.Background(), []model.MetricRollup{{
		Granularity: "1h", TargetID: 1, ProbeType: "icmp", BucketTS: oldBucket,
		SampleCount: 360, SuccessCount: 358, Availability: 99.44, AvgLoss: 0.56,
		MinRTT: &minV, MaxRTT: &maxV, AvgRTT: &avgV, MedianRTT: &medV, P95RTT: &p95V,
	}}); err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/metrics/icmp?target_id=1&range=30d", nil)
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var mRes struct {
		Source string                        `json:"source"`
		Series map[string][]model.ICMPMetric `json:"series"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&mRes)
	resp.Body.Close()
	if mRes.Source != "rollup_1h" || len(mRes.Series["1"]) != 1 {
		t.Fatalf("expected 30d query to read rollup_1h, got source=%s series=%+v", mRes.Source, mRes.Series)
	}

	// 7. Password change immediately revokes old token
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/password",
		bytes.NewBufferString(`{"old_password":"TestPassword123!","new_password":"NewStrongPassword456!"}`))
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("password change failed: status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/targets", nil)
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old token to be revoked (401) after password change, got %d", resp.StatusCode)
	}

	// 7b. /auth/status with revoked token must report authenticated=false and omit gateway details
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/status", nil)
	req.Header.Set("Authorization", "Bearer "+setupRes.Token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var stAfterRevoke struct {
		Initialized     bool   `json:"initialized"`
		Authenticated   bool   `json:"authenticated"`
		DetectedGateway string `json:"detected_gateway"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&stAfterRevoke)
	resp.Body.Close()
	if !stAfterRevoke.Initialized || stAfterRevoke.Authenticated || stAfterRevoke.DetectedGateway != "" {
		t.Fatalf("auth/status leaked info or kept stale auth after password change: %+v", stAfterRevoke)
	}

	// 7c. Idempotent Stop() calls must never panic
	sched.Stop()
	sched.Stop()
	bw.Close()
	bw.Close()

	// 8. Login brute-force rate limiting returns 429
	got429 := false
	for i := 0; i < 15; i++ {
		r, e := http.Post(ts.URL+"/api/v1/auth/login", "application/json",
			bytes.NewBufferString(`{"username":"admin","password":"WrongPassword!"}`))
		if e != nil {
			t.Fatal(e)
		}
		r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests after repeated failed logins")
	}
}
