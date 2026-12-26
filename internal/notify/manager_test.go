package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"homenet-monitor/internal/crypto"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/store/sqlite"
)

func TestOfflineAlertQueueAndRecoveryReplayAndSecretMasking(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "notify.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := crypto.NewBox("notify-test-key", dir)
	if err != nil {
		t.Fatal(err)
	}

	var shouldFail atomic.Bool
	shouldFail.Store(true)
	var receivedBody map[string]any
	var receivedSig string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if shouldFail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		receivedSig = r.Header.Get("X-HomeNet-Signature")
		_ = json.NewDecoder(r.Body).Decode(&receivedBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr := NewManager(st, box, nil)
	ctx := context.Background()

	// Save webhook channel with secret -> must be encrypted in SQLite and masked on list
	ch := &model.AlertChannel{
		Name: "测试Webhook", ChannelType: "webhook", Enabled: true,
		Config: map[string]string{"url": srv.URL, "secret": "my-hmac-secret"},
	}
	if err := mgr.SaveChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}

	maskedList, _ := mgr.ListChannelsMasked(ctx)
	if len(maskedList) != 1 || maskedList[0].Config["secret"] != "******" {
		t.Fatalf("expected secret masked, got %+v", maskedList)
	}
	rawCh, _ := st.GetAlertChannel(ctx, ch.ID)
	if !strings.HasPrefix(rawCh.Config["secret"], "enc:v1:") {
		t.Fatalf("expected secret encrypted at rest in SQLite, got %q", rawCh.Config["secret"])
	}

	// 1. Dispatch during simulated outage -> must queue as pending_retry
	mgr.Dispatch(ctx, "INC-TEST-0001", "incident_critical", "critical", "疑似宽带中断", "测试离线暂存", false)
	pending, _ := st.ListAlertDeliveries(ctx, "pending_retry", 10)
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending_retry delivery during outage, got %+v", pending)
	}

	// Force next_retry_at into the past to test immediate replay on broadband recovery
	pending[0].NextRetryAt = time.Now().UnixMilli() - 1000
	_ = st.UpdateAlertDelivery(ctx, &pending[0])

	// 2. Network recovers -> ReplayPending must deliver with [恢复补发] and HMAC signature!
	shouldFail.Store(false)
	n := mgr.ReplayPending(ctx)
	if n != 1 {
		t.Fatalf("expected 1 replayed delivery, got %d", n)
	}
	if !strings.HasPrefix(receivedSig, "sha256=") {
		t.Fatalf("expected HMAC signature header, got %q", receivedSig)
	}
	titleStr, _ := receivedBody["title"].(string)
	if !strings.Contains(titleStr, "[恢复补发]") {
		t.Fatalf("expected replayed title marker, got %q", titleStr)
	}
}

func TestMaintenanceWindowHelper(t *testing.T) {
	tm := time.Date(2026, 12, 26, 3, 30, 0, 0, time.Local)
	if !inMaintenanceWindow(tm, "03:00", "04:00") {
		t.Fatal("expected 03:30 inside 03:00-04:00")
	}
	if inMaintenanceWindow(tm, "04:00", "05:00") {
		t.Fatal("expected 03:30 outside 04:00-05:00")
	}
	if !inMaintenanceWindow(tm, "23:00", "05:00") {
		t.Fatal("expected 03:30 inside overnight 23:00-05:00")
	}
}
