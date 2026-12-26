package probe

import (
	"context"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"homenet-monitor/internal/model"
)

func TestComputeCycleStatsAndJitterFormula(t *testing.T) {
	// 5 packets sent, 4 received (1 timed out): RTTs in chronological order [10, 20, 14, 18]
	// Loss = 20%
	// Adjacent diffs = |20-10| + |14-20| + |18-14| = 10 + 6 + 4 = 20; Jitter = 20 / 3 = 6.667
	// Sorted = [10, 14, 18, 20]; Median = 16; Avg = 15.5
	cs := ComputeCycleStats(5, []float64{10, 20, 14, 18})
	if cs.LossRate != 20.0 {
		t.Fatalf("expected loss 20.0, got %v", cs.LossRate)
	}
	if cs.MinRTT == nil || *cs.MinRTT != 10 || *cs.MaxRTT != 20 {
		t.Fatalf("unexpected min/max: %v / %v", cs.MinRTT, cs.MaxRTT)
	}
	if cs.MedianRTT == nil || *cs.MedianRTT != 16 {
		t.Fatalf("expected median 16, got %v", *cs.MedianRTT)
	}
	if cs.Jitter == nil || math.Abs(*cs.Jitter-6.667) > 0.002 {
		t.Fatalf("expected jitter 6.667, got %v", *cs.Jitter)
	}

	// 100% packet loss => RTT fields must be nil
	lost := ComputeCycleStats(5, nil)
	if lost.LossRate != 100 || lost.AvgRTT != nil || lost.Jitter != nil {
		t.Fatalf("expected 100%% loss and nil RTTs, got %+v", lost)
	}
}

func TestComputeICMPWindowSummaryExactPercentileNotAveraged(t *testing.T) {
	// Cycle 1: 5 normal packets around 10ms
	// Cycle 2: 5 normal packets around 10ms
	// Cycle 3: 4 normal packets around 10ms + 1 spike of 500ms
	// Pooled 15 samples: 14x 10ms, 1x 500ms -> P95 rank = 0.95*14 = 13.3 -> 10 + 0.3*(500-10) = 157ms
	// (Simple average of cycle P95s would be ~173.3ms, completely different!)
	rows := []model.ICMPMetric{
		{Sent: 5, Received: 5, RTTSamples: []float64{10, 10, 10, 10, 10}},
		{Sent: 5, Received: 5, RTTSamples: []float64{10, 10, 10, 10, 10}},
		{Sent: 5, Received: 5, RTTSamples: []float64{10, 10, 10, 10, 500}},
	}
	sum := ComputeICMPWindowSummary(rows)
	if !sum.DataSufficient {
		t.Fatal("expected DataSufficient=true")
	}
	if sum.P95RTT == nil || math.Abs(*sum.P95RTT-157.0) > 0.01 {
		t.Fatalf("expected exact pooled P95=157.0, got %v", sum.P95RTT)
	}
	if sum.P99RTT == nil || *sum.P99RTT < 400 {
		t.Fatalf("expected P99 near 500ms, got %v", sum.P99RTT)
	}
}

func TestValidateTargetRejectsInjectionAndInvalidInput(t *testing.T) {
	badTargets := []model.Target{
		{Name: "cmd", ProbeType: "icmp", Address: "1.1.1.1; rm -rf /"},
		{Name: "pipe", ProbeType: "icmp", Address: "1.1.1.1 | cat /etc/passwd"},
		{Name: "badport", ProbeType: "tcp", Address: "127.0.0.1", Port: 70000},
		{Name: "badhttp", ProbeType: "http", Address: "ftp://example.com"},
		{Name: "badfreq", ProbeType: "icmp", Address: "1.1.1.1", IntervalSec: 99999},
	}
	for _, bt := range badTargets {
		c := bt
		if err := NormalizeAndValidateTarget(&c); err == nil {
			t.Errorf("expected validation error for target %+v", bt)
		}
	}

	good := model.Target{Name: "ok", ProbeType: "icmp", Address: "223.5.5.5"}
	if err := NormalizeAndValidateTarget(&good); err != nil {
		t.Fatalf("unexpected error for valid target: %v", err)
	}
	if good.IntervalSec != 10 || good.PacketCount != 5 {
		t.Fatalf("defaults not applied: %+v", good)
	}
}

func TestRunTCPAndHTTPAndIPv6Loopback(t *testing.T) {
	// Real local HTTP test server (no mocked probe result)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(10 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("homenet-ok"))
	}))
	defer srv.Close()

	ctx := context.Background()
	httpMetric := RunHTTP(ctx, model.Target{
		ID:                 1,
		ProbeType:          "http",
		Address:            srv.URL,
		HTTPMethod:         "GET",
		HTTPExpectedStatus: 200,
		HTTPMaxBytes:       4096,
		TimeoutMs:          3000,
	})
	if !httpMetric.Success || httpMetric.StatusCode != 200 || httpMetric.ContentBytes != 10 || httpMetric.TotalMs < 8 {
		t.Fatalf("unexpected HTTP metric: %+v", httpMetric)
	}

	// Real TCP probe to local server port
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := net.LookupPort("tcp", portStr)
	tcpMetric := RunTCP(ctx, model.Target{
		ID:        2,
		ProbeType: "tcp",
		Address:   "127.0.0.1",
		Port:      port,
		IPVersion: "ipv4",
		TimeoutMs: 2000,
	})
	if !tcpMetric.Success || tcpMetric.ConnectMs == nil {
		t.Fatalf("unexpected TCP metric: %+v", tcpMetric)
	}

	// Real TCP connection_refused check
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		_, cPortStr, _ := net.SplitHostPort(closedLn.Addr().String())
		cPort, _ := net.LookupPort("tcp", cPortStr)
		_ = closedLn.Close()
		refused := RunTCP(ctx, model.Target{
			ID:        3,
			ProbeType: "tcp",
			Address:   "127.0.0.1",
			Port:      cPort,
			IPVersion: "ipv4",
			TimeoutMs: 1000,
		})
		if refused.Success || refused.ErrorType != "connection_refused" {
			t.Fatalf("expected connection_refused, got %+v", refused)
		}
	}

	// Real IPv6 loopback TCP probe if host supports [::1]
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer ln6.Close()
		go func() {
			if c, e := ln6.Accept(); e == nil {
				_ = c.Close()
			}
		}()
		_, p6Str, _ := net.SplitHostPort(ln6.Addr().String())
		p6, _ := net.LookupPort("tcp", p6Str)
		m6 := RunTCP(ctx, model.Target{
			ID:        4,
			ProbeType: "tcp",
			Address:   "::1",
			Port:      p6,
			IPVersion: "ipv6",
			TimeoutMs: 2000,
		})
		if !m6.Success || m6.IPVersion != "ipv6" {
			t.Fatalf("expected IPv6 TCP success, got %+v", m6)
		}
	}
}

func TestICMPContextCancelAndHTTPHeaderValidationAndRedirect(t *testing.T) {
	// Reject CRLF header injection
	badHdr := model.Target{
		Name: "hdr-inject", ProbeType: "http", Address: "https://example.com",
		HTTPHeaders: map[string]string{"X-Test": "ok\r\nEvil: true"},
	}
	if err := NormalizeAndValidateTarget(&badHdr); err == nil {
		t.Fatal("expected validation error for CRLF in HTTP headers")
	}

	// Pre-canceled context must exit RunICMP immediately without sleeping through 5 packets
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_ = RunICMP(cCtx, model.Target{
		ID: 9, ProbeType: "icmp", Address: "127.0.0.1", IPVersion: "ipv4",
		PacketCount: 5, PacketIntervalMs: 500, TimeoutMs: 1000,
	})
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("RunICMP did not abort promptly on canceled context: took %v", time.Since(start))
	}

	// Real 302 redirect timing accumulation
	finalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("final"))
	}))
	defer finalSrv.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, finalSrv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()

	hm := RunHTTP(context.Background(), model.Target{
		ID: 10, ProbeType: "http", Address: redirSrv.URL, HTTPMethod: "GET",
		HTTPExpectedStatus: 200, HTTPMaxBytes: 4096, TimeoutMs: 3000,
	})
	if !hm.Success || hm.StatusCode != 200 || hm.ContentBytes != 5 || hm.TotalMs < 0 {
		t.Fatalf("unexpected redirected HTTP metric: %+v", hm)
	}
}
