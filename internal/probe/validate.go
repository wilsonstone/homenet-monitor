package probe

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"homenet-monitor/internal/model"
)

var (
	hostPattern  = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)
	ifacePattern = regexp.MustCompile(`^[a-zA-Z0-9._:@-]{1,32}$`)
)

// NormalizeAndValidateTarget sanitizes defaults and strictly validates a target
// to prevent malformed probes, DoS frequencies, or unsafe characters.
func NormalizeAndValidateTarget(t *model.Target) error {
	t.Name = strings.TrimSpace(t.Name)
	t.GroupName = strings.TrimSpace(t.GroupName)
	t.ProbeType = strings.ToLower(strings.TrimSpace(t.ProbeType))
	t.Address = strings.TrimSpace(t.Address)
	t.IPVersion = strings.ToLower(strings.TrimSpace(t.IPVersion))
	t.SourceIP = strings.TrimSpace(t.SourceIP)
	t.InterfaceName = strings.TrimSpace(t.InterfaceName)
	t.DNSProtocol = strings.ToLower(strings.TrimSpace(t.DNSProtocol))
	t.DNSQueryDomain = strings.TrimSpace(t.DNSQueryDomain)
	t.DNSRecordType = strings.ToUpper(strings.TrimSpace(t.DNSRecordType))
	t.HTTPMethod = strings.ToUpper(strings.TrimSpace(t.HTTPMethod))

	if t.Name == "" {
		return errors.New("目标名称不能为空")
	}
	if len(t.Name) > 100 {
		return errors.New("目标名称长度不能超过 100 字符")
	}
	if t.GroupName == "" {
		t.GroupName = "自定义目标"
	}
	if t.IPVersion == "" {
		t.IPVersion = "auto"
	}
	switch t.IPVersion {
	case "auto", "ipv4", "ipv6":
	default:
		return errors.New("ip_version 必须为 auto、ipv4 或 ipv6")
	}
	if t.SourceIP != "" && net.ParseIP(t.SourceIP) == nil {
		return errors.New("source_ip 不是有效的 IP 地址")
	}
	if t.InterfaceName != "" && !ifacePattern.MatchString(t.InterfaceName) {
		return errors.New("interface_name 格式不合法")
	}

	if t.Address == "" {
		return errors.New("目标地址不能为空")
	}
	// Guard against shell metacharacters / whitespace
	if strings.ContainsAny(t.Address, " \t\r\n;|&$`<>\\") {
		return errors.New("目标地址包含非法字符")
	}

	switch t.ProbeType {
	case "icmp":
		if !hostPattern.MatchString(t.Address) {
			return errors.New("ICMP 目标必须为有效 IP 或域名")
		}
		if t.IntervalSec <= 0 {
			t.IntervalSec = 10
		}
		if t.IntervalSec < 1 || t.IntervalSec > 3600 {
			return errors.New("ICMP 探测周期需在 1~3600 秒之间")
		}
		if t.TimeoutMs <= 0 {
			t.TimeoutMs = 2000
		}
		if t.TimeoutMs < 200 || t.TimeoutMs > 15000 {
			return errors.New("ICMP 超时需在 200~15000 毫秒之间")
		}
		if t.PacketCount <= 0 {
			t.PacketCount = 5
		}
		if t.PacketCount < 1 || t.PacketCount > 10 {
			return errors.New("ICMP 单周期包数需在 1~10 之间")
		}
		if t.PacketIntervalMs <= 0 {
			t.PacketIntervalMs = 200
		}
		if t.PacketIntervalMs < 50 || t.PacketIntervalMs > 2000 {
			return errors.New("ICMP 包间隔需在 50~2000 毫秒之间")
		}
		if t.LossWarnPct <= 0 {
			t.LossWarnPct = 2.0
		}
		if t.LatencyWarnMs <= 0 {
			t.LatencyWarnMs = 100.0
		}

	case "tcp":
		if !hostPattern.MatchString(t.Address) {
			return errors.New("TCP 目标必须为有效 IP 或域名")
		}
		if t.Port < 1 || t.Port > 65535 {
			return errors.New("TCP 端口需在 1~65535 之间")
		}
		if t.IntervalSec <= 0 {
			t.IntervalSec = 30
		}
		if t.IntervalSec < 5 || t.IntervalSec > 3600 {
			return errors.New("TCP 探测周期需在 5~3600 秒之间")
		}
		if t.TimeoutMs <= 0 {
			t.TimeoutMs = 3000
		}
		if t.TimeoutMs < 200 || t.TimeoutMs > 30000 {
			return errors.New("TCP 超时需在 200~30000 毫秒之间")
		}
		if t.LatencyWarnMs <= 0 {
			t.LatencyWarnMs = 200.0
		}

	case "dns":
		if t.DNSProtocol == "" {
			t.DNSProtocol = "udp"
		}
		switch t.DNSProtocol {
		case "udp", "tcp", "dot", "doh":
		default:
			return errors.New("dns_protocol 必须为 udp、tcp、dot 或 doh")
		}
		if t.DNSProtocol == "doh" {
			u, err := url.Parse(t.Address)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return errors.New("DoH 目标地址必须为完整的 https:// URL")
			}
		} else {
			if !hostPattern.MatchString(t.Address) {
				return errors.New("DNS 服务器地址格式不合法")
			}
			if t.Port <= 0 {
				if t.DNSProtocol == "dot" {
					t.Port = 853
				} else {
					t.Port = 53
				}
			}
			if t.Port < 1 || t.Port > 65535 {
				return errors.New("DNS 端口需在 1~65535 之间")
			}
		}
		if t.DNSQueryDomain == "" {
			t.DNSQueryDomain = "www.baidu.com"
		}
		if !hostPattern.MatchString(t.DNSQueryDomain) {
			return errors.New("DNS 查询域名格式不合法")
		}
		if t.DNSRecordType == "" {
			t.DNSRecordType = "A"
		}
		if t.DNSRecordType != "A" && t.DNSRecordType != "AAAA" {
			return errors.New("DNS 记录类型仅支持 A 或 AAAA")
		}
		if t.IntervalSec <= 0 {
			t.IntervalSec = 30
		}
		if t.IntervalSec < 5 || t.IntervalSec > 3600 {
			return errors.New("DNS 探测周期需在 5~3600 秒之间")
		}
		if t.TimeoutMs <= 0 {
			t.TimeoutMs = 3000
		}
		if t.TimeoutMs < 300 || t.TimeoutMs > 15000 {
			return errors.New("DNS 超时需在 300~15000 毫秒之间")
		}

	case "http":
		u, err := url.Parse(t.Address)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("HTTP 目标地址必须为完整的 http:// 或 https:// URL")
		}
		if t.HTTPMethod == "" {
			t.HTTPMethod = "GET"
		}
		if t.HTTPMethod != "GET" && t.HTTPMethod != "HEAD" {
			return errors.New("HTTP 请求方式仅支持 GET 或 HEAD")
		}
		if t.HTTPMaxBytes <= 0 {
			t.HTTPMaxBytes = 262144 // 256 KB
		}
		if t.HTTPMaxBytes > 2*1024*1024 {
			return errors.New("单次 HTTP 下载限制不能超过 2MB")
		}
		if t.IntervalSec <= 0 {
			t.IntervalSec = 60
		}
		if t.IntervalSec < 10 || t.IntervalSec > 3600 {
			return errors.New("HTTP 探测周期需在 10~3600 秒之间")
		}
		if t.TimeoutMs <= 0 {
			t.TimeoutMs = 8000
		}
		if t.TimeoutMs < 500 || t.TimeoutMs > 30000 {
			return errors.New("HTTP 超时需在 500~30000 毫秒之间")
		}
		if t.HTTPExpectedStatus < 0 || t.HTTPExpectedStatus > 599 {
			return errors.New("期望 HTTP 状态码无效")
		}
		if len(t.HTTPHeaders) > 20 {
			return errors.New("自定义 HTTP 请求头不能超过 20 项")
		}
		for k, v := range t.HTTPHeaders {
			if strings.ContainsAny(k, "\r\n:") || strings.ContainsAny(v, "\r\n") || len(k) > 128 || len(v) > 1024 {
				return errors.New("自定义 HTTP 请求头包含非法换行或长度超限")
			}
		}

	default:
		return fmt.Errorf("不支持的探测类型: %s", t.ProbeType)
	}

	if t.Tags == nil {
		t.Tags = []string{}
	}
	return nil
}
