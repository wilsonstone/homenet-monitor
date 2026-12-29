package speedtest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store/sqlite"
)

type stubWANLoad struct {
	rx, tx float64
	ok     bool
}

func (s stubWANLoad) CurrentWANMbps() (float64, float64, bool) {
	return s.rx, s.tx, s.ok
}

func TestSpeedtestHTTPBufferbloatBudgetAndDefer(t *testing.T) {
	// Local deterministic HTTP test server (serves 2MB download & accepts upload)
	payload := make([]byte, 2*1024*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(payload)
			return
		}
		if r.URL.Path == "/up" {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	st, err := sqlite.Open(filepath.Join(t.TempDir(), "st.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mgr := NewManager(st, nil, nil)
	// Default auto speedtest must be disabled per spec
	if mgr.GetConfig().AutoEnabled {
		t.Fatal("expected AutoEnabled to default to false")
	}

	cfg := mgr.GetConfig()
	cfg.Provider = "http"
	cfg.DownloadURL = srv.URL + "/down"
	cfg.UploadURL = srv.URL + "/up"
	cfg.Concurrency = 2
	cfg.DurationSec = 3
	cfg.ContractDownMbps = 500
	cfg.ContractUpMbps = 100
	cfg.DailyBudgetMB = 2048
	cfg.ProbeTargetAddress = "127.0.0.1"
	if _, err := mgr.SaveConfig(context.Background(), cfg); err != nil {
		t.Fatalf("save config failed: %v", err)
	}

	// 1. High-load auto-deferral on scheduled run
	mgr.SetWANLoadProvider(stubWANLoad{rx: 320, tx: 10, ok: true}) // 64% > 40%
	defRes, err := mgr.Run(context.Background(), RunRequest{TriggerType: "scheduled"})
	if err != nil {
		t.Fatalf("expected clean defer without error, got %v", err)
	}
	if defRes.DeferredReason == "" || defRes.BytesUsed != 0 {
		t.Fatalf("expected deferred scheduled speedtest, got %+v", defRes)
	}

	// 2. Manual HTTP speedtest executes and persists real bytes & Mbps
	mgr.SetWANLoadProvider(stubWANLoad{rx: 5, tx: 1, ok: true})
	res, err := mgr.Run(context.Background(), RunRequest{TriggerType: "manual", Force: true})
	if err != nil {
		t.Fatalf("manual HTTP speedtest failed: %v", err)
	}
	if res.DownloadMbps <= 0 || res.UploadMbps <= 0 || res.BytesUsed <= 0 {
		t.Fatalf("expected positive real throughput & bytes, got %+v", res)
	}
	if res.DownCompliancePct == nil || *res.DownCompliancePct <= 0 {
		t.Fatalf("expected compliance percentage, got %+v", res)
	}
	if mgr.IsLoadTestActive() {
		t.Fatal("load test active flag leaked after completion")
	}

	// 3. Bufferbloat grading boundary tests (A+ through F)
	g := model.DefaultBufferbloatGrades()
	cases := []struct {
		delta float64
		want  string
	}{
		{2.0, "A+"},
		{10.0, "A"},
		{25.0, "B"},
		{45.0, "C"},
		{100.0, "D"},
		{220.0, "F"},
	}
	for _, tc := range cases {
		if got := GradeBufferbloat(tc.delta, g); got != tc.want {
			t.Fatalf("GradeBufferbloat(%.1f) = %s, want %s", tc.delta, got, tc.want)
		}
	}
	rec := BuildSQMRecommendation("D", nil, nil, nil, 300, 30)
	if !strings.Contains(rec, "CAKE") || !strings.Contains(rec, "SQM") {
		t.Fatalf("expected SQM/CAKE recommendation for grade D, got: %s", rec)
	}

	// 4. Daily traffic budget enforcement
	cfg.DailyBudgetMB = 1
	if _, err := mgr.SaveConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	_, err = mgr.Run(context.Background(), RunRequest{TriggerType: "manual"})
	if err == nil || !strings.Contains(err.Error(), "每日上限") {
		t.Fatalf("expected daily budget enforcement error, got %v", err)
	}

	// 5. Reject shell injection in iperf3 host
	badCfg := cfg
	badCfg.IperfHost = "1.2.3.4;rm -rf /"
	if _, err := mgr.SaveConfig(context.Background(), badCfg); err == nil {
		t.Fatal("expected validation error for shell characters in iperf3 host")
	}

	// 6. Accurate Speedtest CLI flavor detection (Ookla vs Python speedtest-cli)
	if isOoklaVersionOutput("speedtest-cli 2.1.3\nPython 3.12.16") {
		t.Fatal("Python speedtest-cli must not be misidentified as Ookla CLI")
	}
	if !isOoklaVersionOutput("Speedtest by Ookla 1.2.0.84 (ea6b6773cf) Linux/x86_64-linux-musl") {
		t.Fatal("Official Ookla CLI should be detected as Ookla")
	}
	// 7. Extract final result JSON even when Ookla prints EULA banner & log lines first
	rawOokla := "=== EULA ===\nLicense acceptance recorded.\n{\"type\":\"log\",\"level\":\"error\"}\n{\"type\":\"result\",\"download\":{\"bandwidth\":62879826}}\n"
	extracted := string(extractOoklaResultJSON([]byte(rawOokla)))
	if !strings.HasPrefix(extracted, `{"type":"result"`) {
		t.Fatalf("expected result JSON line, got %q", extracted)
	}
}
