package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"time"

	"homenet-monitor/internal/model"
)

// RunHTTP performs a real HTTP/HTTPS probe using httptrace to capture exact stage timings:
// DNS -> TCP -> TLS -> TTFB -> Download, plus TLS certificate expiry and bounded response download.
func RunHTTP(ctx context.Context, t model.Target) model.HTTPMetric {
	nowMs := time.Now().UnixMilli()
	timeout := time.Duration(t.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	method := t.HTTPMethod
	if method == "" {
		method = http.MethodGet
	}
	maxBytes := int64(t.HTTPMaxBytes)
	if maxBytes <= 0 {
		maxBytes = 262144
	}

	m := model.HTTPMetric{
		TargetID:        t.ID,
		TS:              nowMs,
		URL:             t.Address,
		TLSCertDaysLeft: -1,
		ErrorCategory:   "none",
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		dnsStart, connStart, tlsStart time.Time
		dnsDur, tcpDur, tlsDur        time.Duration
		connDone, tlsDone             time.Time
		gotFirstByte                  time.Time
		resolvedIP                    string
		certDaysLeft                  = -1
	)

	trace := &httptrace.ClientTrace{
		DNSStart: func(_ httptrace.DNSStartInfo) {
			dnsStart = time.Now()
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			if !dnsStart.IsZero() {
				dnsDur += time.Since(dnsStart)
				dnsStart = time.Time{}
			}
			if len(info.Addrs) > 0 && resolvedIP == "" {
				resolvedIP = info.Addrs[0].IP.String()
			}
		},
		ConnectStart: func(_, _ string) {
			connStart = time.Now()
		},
		ConnectDone: func(_, addr string, err error) {
			connDone = time.Now()
			if !connStart.IsZero() {
				tcpDur += connDone.Sub(connStart)
				connStart = time.Time{}
			}
			if err == nil && addr != "" {
				if h, _, e := net.SplitHostPort(addr); e == nil {
					resolvedIP = h
				}
			}
		},
		TLSHandshakeStart: func() {
			tlsStart = time.Now()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			tlsDone = time.Now()
			if !tlsStart.IsZero() {
				tlsDur += tlsDone.Sub(tlsStart)
				tlsStart = time.Time{}
			}
			if err == nil && len(state.PeerCertificates) > 0 {
				notAfter := state.PeerCertificates[0].NotAfter
				certDaysLeft = int(time.Until(notAfter).Hours() / 24.0)
			}
		},
		GotFirstResponseByte: func() {
			gotFirstByte = time.Now()
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, trace), method, t.Address, nil)
	if err != nil {
		m.ErrorCategory = "http_error"
		m.ErrorMsg = err.Error()
		return m
	}
	req.Header.Set("User-Agent", "HomeNet-Monitor/0.1 (Network Quality Probe)")
	for k, v := range t.HTTPHeaders {
		if k != "" {
			req.Header.Set(k, v)
		}
	}

	dialer := &net.Dialer{
		Timeout: timeout,
		Control: bindInterfaceControl(t.InterfaceName),
	}
	if t.SourceIP != "" {
		if src := net.ParseIP(t.SourceIP); src != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: src}
		}
	}

	// Fresh non-keepalive transport per probe so DNS/TCP/TLS timings are always genuine and uncached.
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			switch t.IPVersion {
			case "ipv4":
				network = "tcp4"
			case "ipv6":
				network = "tcp6"
			}
			return dialer.DialContext(c, network, addr)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// Do not blindly follow long redirect chains on HEAD/GET probes; allow up to 3 hops.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	reqStart := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		m.TotalMs = round3(float64(time.Since(reqStart).Microseconds()) / 1000.0)
		m.ResolvedIP = resolvedIP
		m.ErrorCategory = classifyHTTPError(err, 0)
		m.ErrorMsg = err.Error()
		fillStageTimings(&m, dnsDur, tcpDur, tlsDur, connDone, tlsDone, gotFirstByte, time.Now())
		return m
	}
	defer resp.Body.Close()

	// Bounded body read to avoid excessive home broadband traffic.
	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
	finish := time.Now()

	m.StatusCode = resp.StatusCode
	m.ContentBytes = n
	m.ResolvedIP = resolvedIP
	m.TLSCertDaysLeft = certDaysLeft
	m.TotalMs = round3(float64(finish.Sub(reqStart).Microseconds()) / 1000.0)
	fillStageTimings(&m, dnsDur, tcpDur, tlsDur, connDone, tlsDone, gotFirstByte, finish)

	if readErr != nil && !errors.Is(readErr, io.EOF) {
		m.ErrorCategory = "network_error"
		m.ErrorMsg = readErr.Error()
		return m
	}

	expected := t.HTTPExpectedStatus
	if expected > 0 {
		m.Success = resp.StatusCode == expected
	} else {
		m.Success = resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	if !m.Success {
		m.ErrorCategory = classifyHTTPError(nil, resp.StatusCode)
		m.ErrorMsg = fmt.Sprintf("HTTP 状态码 %d (期望 %d)", resp.StatusCode, expected)
	}
	return m
}

func fillStageTimings(m *model.HTTPMetric, dnsDur, tcpDur, tlsDur time.Duration, connDone, tlsDone, gotFirstByte, finish time.Time) {
	if dnsDur > 0 {
		m.DNSMs = round3(float64(dnsDur.Microseconds()) / 1000.0)
	}
	if tcpDur > 0 {
		m.TCPMs = round3(float64(tcpDur.Microseconds()) / 1000.0)
	}
	if tlsDur > 0 {
		m.TLSMs = round3(float64(tlsDur.Microseconds()) / 1000.0)
	}
	if !gotFirstByte.IsZero() {
		waitAnchor := connDone
		if !tlsDone.IsZero() {
			waitAnchor = tlsDone
		}
		if !waitAnchor.IsZero() && gotFirstByte.After(waitAnchor) {
			m.TTFBMs = round3(float64(gotFirstByte.Sub(waitAnchor).Microseconds()) / 1000.0)
		}
		if finish.After(gotFirstByte) {
			m.DownloadMs = round3(float64(finish.Sub(gotFirstByte).Microseconds()) / 1000.0)
		}
	}
}

func classifyHTTPError(err error, statusCode int) string {
	if err != nil {
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "no such host") || strings.Contains(msg, "lookup "):
			return "dns_error"
		case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
			return "tls_error"
		default:
			return "network_error"
		}
	}
	switch {
	case statusCode == 401 || statusCode == 403 || statusCode == 429 || statusCode == 451:
		return "access_restricted"
	case statusCode >= 500:
		return "service_error"
	case statusCode >= 400:
		return "http_error"
	default:
		return "none"
	}
}
