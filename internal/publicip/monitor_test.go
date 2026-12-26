package publicip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"homenet-monitor/internal/store/sqlite"
)

func TestDetectCGNATAndPublicIPHistory(t *testing.T) {
	// 1. CGNAT classification matrix
	st1, _ := DetectCGNAT("", "114.80.1.2")
	if st1 != "unconfirmed" {
		t.Fatalf("expected unconfirmed when WAN IP missing, got %s", st1)
	}
	st2, _ := DetectCGNAT("100.64.12.34", "114.80.1.2")
	if st2 != "suspected_cgnat" {
		t.Fatalf("expected suspected_cgnat for 100.64.0.0/10, got %s", st2)
	}
	st3, _ := DetectCGNAT("192.168.1.2", "114.80.1.2")
	if st3 != "double_nat_or_cgnat" {
		t.Fatalf("expected double_nat_or_cgnat for RFC1918, got %s", st3)
	}
	st4, _ := DetectCGNAT("114.80.1.2", "114.80.1.2")
	if st4 != "public_direct" {
		t.Fatalf("expected public_direct when WAN == Public, got %s", st4)
	}

	// 2. End-to-end check + IP change detection against local httptest server
	var curIP atomic.Value
	curIP.Store("223.5.5.5")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(curIP.Load().(string)))
	}))
	defer srv.Close()

	st, err := sqlite.Open(filepath.Join(t.TempDir(), "pubip.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mon := NewMonitor(st, nil, nil)
	cfg := mon.GetConfig()
	cfg.Enabled = true
	cfg.IPv4Endpoints = []string{srv.URL}
	cfg.IPv6Endpoints = nil
	cfg.ManualWANIP = "100.64.20.1"
	if _, err := mon.SaveConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	rec1, err := mon.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("first check failed: %v", err)
	}
	if rec1.IPv4 != "223.5.5.5" || rec1.CGNATStatus != "suspected_cgnat" || rec1.IPv4Changed {
		t.Fatalf("unexpected first record: %+v", rec1)
	}

	// Simulate ISP reassigning public IPv4
	curIP.Store("119.29.29.29")
	rec2, err := mon.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("second check failed: %v", err)
	}
	if !rec2.IPv4Changed || rec2.IPv4 != "119.29.29.29" {
		t.Fatalf("expected IPv4Changed=true on new IP, got %+v", rec2)
	}
	hist, _ := st.ListPublicIPHistory(context.Background(), 10)
	if len(hist) < 2 {
		t.Fatalf("expected >=2 history entries, got %d", len(hist))
	}
}
