package probe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"homenet-monitor/internal/model"
)

// RunTCP executes a real TCP handshake probe and categorizes connection errors.
func RunTCP(ctx context.Context, t model.Target) model.TCPMetric {
	nowMs := time.Now().UnixMilli()
	timeout := time.Duration(t.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	m := model.TCPMetric{
		TargetID:  t.ID,
		TS:        nowMs,
		ErrorType: "none",
	}

	resCtx, cancel := context.WithTimeout(ctx, timeout)
	ip, ipVer, err := ResolveHost(resCtx, t.Address, t.IPVersion)
	cancel()
	if err != nil {
		m.IPVersion = t.IPVersion
		m.ErrorType = "dns_error"
		m.ErrorMsg = err.Error()
		return m
	}
	m.ResolvedIP = ip.String()
	m.IPVersion = ipVer

	dialNet := "tcp4"
	if ipVer == "ipv6" {
		dialNet = "tcp6"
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

	addr := net.JoinHostPort(ip.String(), strconv.Itoa(t.Port))
	dialCtx, cancelDial := context.WithTimeout(ctx, timeout)
	defer cancelDial()

	start := time.Now()
	conn, err := dialer.DialContext(dialCtx, dialNet, addr)
	elapsed := round3(float64(time.Since(start).Microseconds()) / 1000.0)
	if err != nil {
		m.Success = false
		m.ErrorType = classifyTCPError(err)
		m.ErrorMsg = err.Error()
		return m
	}
	_ = conn.Close()
	m.Success = true
	m.ConnectMs = &elapsed
	return m
}

func classifyTCPError(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection_refused"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "reset"
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return "network_unreachable"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return "connection_refused"
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return "timeout"
	case strings.Contains(msg, "unreachable") || strings.Contains(msg, "no route"):
		return "network_unreachable"
	case strings.Contains(msg, "reset"):
		return "reset"
	default:
		return "other"
	}
}
