package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"homenet-monitor/internal/model"
)

// RunDNS executes a real DNS query using UDP, TCP, DoT (TLS), or DoH (RFC 8484).
// prevAnswers can be supplied to track whether the returned IP set changed (informational only;
// CDN multi-IP rotation is normal and never blindly treated as DNS poisoning).
func RunDNS(ctx context.Context, t model.Target, prevAnswers []string) model.DNSMetric {
	nowMs := time.Now().UnixMilli()
	timeout := time.Duration(t.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	proto := t.DNSProtocol
	if proto == "" {
		proto = "udp"
	}
	domain := t.DNSQueryDomain
	if domain == "" {
		domain = "www.baidu.com"
	}
	recType := t.DNSRecordType
	if recType == "" {
		recType = "A"
	}

	m := model.DNSMetric{
		TargetID:   t.ID,
		TS:         nowMs,
		Server:     t.Address,
		Protocol:   proto,
		Domain:     domain,
		RecordType: recType,
		Answers:    []string{},
	}

	qtype := dns.TypeA
	if recType == "AAAA" {
		qtype = dns.TypeAAAA
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), qtype)
	msg.RecursionDesired = true

	var resp *dns.Msg
	var rtt time.Duration
	var err error

	if proto == "doh" {
		resp, rtt, err = queryDoH(ctx, t.Address, msg, timeout)
	} else {
		port := t.Port
		if port <= 0 {
			if proto == "dot" {
				port = 853
			} else {
				port = 53
			}
		}
		serverAddr := net.JoinHostPort(t.Address, strconv.Itoa(port))
		client := &dns.Client{
			Timeout: timeout,
		}
		switch proto {
		case "udp":
			switch t.IPVersion {
			case "ipv4":
				client.Net = "udp4"
			case "ipv6":
				client.Net = "udp6"
			default:
				client.Net = "udp"
			}
		case "tcp":
			switch t.IPVersion {
			case "ipv4":
				client.Net = "tcp4"
			case "ipv6":
				client.Net = "tcp6"
			default:
				client.Net = "tcp"
			}
		case "dot":
			switch t.IPVersion {
			case "ipv4":
				client.Net = "tcp4-tls"
			case "ipv6":
				client.Net = "tcp6-tls"
			default:
				client.Net = "tcp-tls"
			}
			client.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: t.Address,
			}
		}
		resp, rtt, err = client.ExchangeContext(ctx, msg, serverAddr)
	}

	if err != nil {
		m.Success = false
		if strings.Contains(strings.ToLower(err.Error()), "timeout") || strings.Contains(strings.ToLower(err.Error()), "deadline") {
			m.RCode = "TIMEOUT"
		} else {
			m.RCode = "ERROR"
		}
		m.ErrorMsg = err.Error()
		return m
	}

	lat := round3(float64(rtt.Microseconds()) / 1000.0)
	m.LatencyMs = &lat
	m.RCode = dns.RcodeToString[resp.Rcode]
	if m.RCode == "" {
		m.RCode = fmt.Sprintf("RCODE_%d", resp.Rcode)
	}

	answers := make([]string, 0, len(resp.Answer))
	minTTL := -1
	for _, rr := range resp.Answer {
		ttl := int(rr.Header().Ttl)
		if minTTL == -1 || ttl < minTTL {
			minTTL = ttl
		}
		switch v := rr.(type) {
		case *dns.A:
			answers = append(answers, v.A.String())
		case *dns.AAAA:
			answers = append(answers, v.AAAA.String())
		}
	}
	if minTTL < 0 {
		minTTL = 0
	}
	sort.Strings(answers)
	m.Answers = answers
	m.MinTTL = minTTL
	m.Success = resp.Rcode == dns.RcodeSuccess

	if len(prevAnswers) > 0 && len(answers) > 0 {
		prevSorted := make([]string, len(prevAnswers))
		copy(prevSorted, prevAnswers)
		sort.Strings(prevSorted)
		if strings.Join(prevSorted, ",") != strings.Join(answers, ",") {
			m.AnswerChanged = true
		}
	}
	return m
}

func queryDoH(ctx context.Context, endpoint string, msg *dns.Msg, timeout time.Duration) (*dns.Msg, time.Duration, error) {
	wire, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	transport := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
	start := time.Now()
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	rtt := time.Since(start)
	if err != nil {
		return nil, rtt, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, rtt, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, rtt, err
	}
	return out, rtt, nil
}
