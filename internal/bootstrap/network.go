package bootstrap

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"homenet-monitor/internal/model"
)

type NetInterfaceInfo struct {
	Name   string   `json:"name"`
	MAC    string   `json:"mac"`
	Flags  string   `json:"flags"`
	MTU    int      `json:"mtu"`
	IPv4s  []string `json:"ipv4s"`
	IPv6s  []string `json:"ipv6s"`
	IsUp   bool     `json:"is_up"`
	IsLoop bool     `json:"is_loopback"`
}

// DetectDefaultGateway returns the best-effort default IPv4 gateway and interface name.
// It uses /proc/net/route on Linux (zero subprocess) and falls back to netstat on macOS.
func DetectDefaultGateway() (gateway string, iface string) {
	if runtime.GOOS == "linux" {
		if gw, ifn := detectLinuxGateway(); gw != "" {
			return gw, ifn
		}
	}
	if runtime.GOOS == "darwin" {
		if gw, ifn := detectDarwinGateway(); gw != "" {
			return gw, ifn
		}
	}
	return "", ""
}

func detectLinuxGateway() (string, string) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		if fields[1] == "00000000" && fields[2] != "00000000" {
			b, err := hex.DecodeString(fields[2])
			if err == nil && len(b) == 4 {
				// /proc/net/route stores IPv4 in host byte order (little-endian on x86_64/arm64)
				ip := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
				return ip, fields[0]
			}
		}
	}
	return "", ""
}

func detectDarwinGateway() (string, string) {
	out, err := exec.Command("netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return "", ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 4 && fields[0] == "default" {
			gw := fields[1]
			if net.ParseIP(gw) != nil {
				return gw, fields[3]
			}
		}
	}
	return "", ""
}

func ListInterfaces() []NetInterfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	res := make([]NetInterfaceInfo, 0, len(ifaces))
	for _, ifc := range ifaces {
		info := NetInterfaceInfo{
			Name:   ifc.Name,
			MAC:    ifc.HardwareAddr.String(),
			Flags:  ifc.Flags.String(),
			MTU:    ifc.MTU,
			IsUp:   ifc.Flags&net.FlagUp != 0,
			IsLoop: ifc.Flags&net.FlagLoopback != 0,
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ipNet.IP.To4() != nil {
					info.IPv4s = append(info.IPv4s, ipNet.String())
				} else {
					info.IPv6s = append(info.IPv6s, ipNet.String())
				}
			}
		}
		if len(info.IPv4s) > 0 || len(info.IPv6s) > 0 {
			res = append(res, info)
		}
	}
	return res
}

// DefaultTemplates returns editable candidate monitoring targets covering core home broadband scenarios.
func DefaultTemplates() []model.Target {
	gw, _ := DetectDefaultGateway()
	list := make([]model.Target, 0, 24)

	if gw != "" {
		list = append(list, model.Target{
			Name:             "家庭默认网关 (" + gw + ")",
			GroupName:        "家庭路由器",
			ProbeType:        "icmp",
			Address:          gw,
			IPVersion:        "ipv4",
			IntervalSec:      2,
			TimeoutMs:        1000,
			PacketCount:      3,
			PacketIntervalMs: 200,
			LossWarnPct:      1,
			LatencyWarnMs:    15,
			Tags:             []string{"lan", "gateway"},
			IsCore:           true,
			Enabled:          true,
			Description:      "自动识别的本机默认网关，用于区分局域网故障与宽带外网故障",
		})
	} else {
		list = append(list, model.Target{
			Name:             "家庭默认网关 (请修改为路由器IP)",
			GroupName:        "家庭路由器",
			ProbeType:        "icmp",
			Address:          "192.168.1.1",
			IPVersion:        "ipv4",
			IntervalSec:      2,
			TimeoutMs:        1000,
			PacketCount:      3,
			PacketIntervalMs: 200,
			LossWarnPct:      1,
			LatencyWarnMs:    15,
			Tags:             []string{"lan", "gateway"},
			IsCore:           true,
			Enabled:          false,
			Description:      "未自动识别到物理默认网关，请修改为实际路由器 LAN IP 后启用",
		})
	}

	templates := []model.Target{
		// 国内公共DNS (ICMP)
		{
			Name: "阿里公共DNS (ICMP)", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "223.5.5.5",
			IPVersion: "ipv4", IntervalSec: 10, TimeoutMs: 2000, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 2, LatencyWarnMs: 80, Tags: []string{"domestic", "dns"}, IsCore: true, Enabled: true,
			Description: "国内核心连通性参考节点（阿里云公共DNS）",
		},
		{
			Name: "腾讯DNSPod (ICMP)", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "119.29.29.29",
			IPVersion: "ipv4", IntervalSec: 10, TimeoutMs: 2000, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 2, LatencyWarnMs: 80, Tags: []string{"domestic", "dns"}, IsCore: true, Enabled: true,
			Description: "国内核心连通性参考节点（腾讯公共DNS）",
		},
		{
			Name: "114DNS (ICMP)", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "114.114.114.114",
			IPVersion: "ipv4", IntervalSec: 10, TimeoutMs: 2000, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 2, LatencyWarnMs: 80, Tags: []string{"domestic", "dns"}, IsCore: true, Enabled: true,
			Description: "国内多线公共DNS节点",
		},
		{
			Name: "百度公共DNS (ICMP)", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "180.76.76.76",
			IPVersion: "ipv4", IntervalSec: 10, TimeoutMs: 2000, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 2, LatencyWarnMs: 100, Tags: []string{"domestic", "dns"}, IsCore: false, Enabled: true,
			Description: "百度公共DNS参考节点",
		},
		// IPv6 国内参考
		{
			Name: "阿里DNS IPv6 (ICMPv6)", GroupName: "国内公共DNS", ProbeType: "icmp", Address: "2400:3200::1",
			IPVersion: "ipv6", IntervalSec: 15, TimeoutMs: 2500, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 2, LatencyWarnMs: 100, Tags: []string{"domestic", "ipv6"}, IsCore: false, Enabled: false,
			Description: "IPv6 网络质量对比节点（如家庭宽带支持 IPv6 请启用）",
		},
		// 国际公共DNS
		{
			Name: "Cloudflare DNS (ICMP)", GroupName: "国际公共DNS", ProbeType: "icmp", Address: "1.1.1.1",
			IPVersion: "ipv4", IntervalSec: 15, TimeoutMs: 2500, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 5, LatencyWarnMs: 200, Tags: []string{"international", "dns"}, IsCore: false, Enabled: true,
			Description: "国际网络连通性参考节点",
		},
		{
			Name: "Google DNS (ICMP)", GroupName: "国际公共DNS", ProbeType: "icmp", Address: "8.8.8.8",
			IPVersion: "ipv4", IntervalSec: 15, TimeoutMs: 2500, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 5, LatencyWarnMs: 220, Tags: []string{"international", "dns"}, IsCore: false, Enabled: true,
			Description: "国际网络连通性参考节点",
		},
		// 国内互联网 (ICMP + HTTP)
		{
			Name: "百度 (ICMP)", GroupName: "国内互联网", ProbeType: "icmp", Address: "www.baidu.com",
			IPVersion: "ipv4", IntervalSec: 10, TimeoutMs: 2000, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 2, LatencyWarnMs: 80, Tags: []string{"domestic", "web"}, IsCore: true, Enabled: true,
			Description: "国内主流互联网目标",
		},
		{
			Name: "腾讯网 (ICMP)", GroupName: "国内互联网", ProbeType: "icmp", Address: "www.qq.com",
			IPVersion: "ipv4", IntervalSec: 15, TimeoutMs: 2000, PacketCount: 5, PacketIntervalMs: 200,
			LossWarnPct: 2, LatencyWarnMs: 80, Tags: []string{"domestic", "web"}, IsCore: false, Enabled: true,
			Description: "国内主流互联网目标",
		},
		// TCP 探测示例
		{
			Name: "GitHub HTTPS端口 (TCP 443)", GroupName: "国际互联网", ProbeType: "tcp", Address: "github.com",
			Port: 443, IPVersion: "ipv4", IntervalSec: 30, TimeoutMs: 5000,
			LossWarnPct: 5, LatencyWarnMs: 300, Tags: []string{"international", "tcp"}, IsCore: false, Enabled: true,
			Description: "针对禁 Ping 或国际链路使用 TCP 443 建连耗时监测",
		},
		{
			Name: "Bilibili HTTPS端口 (TCP 443)", GroupName: "视频业务", ProbeType: "tcp", Address: "www.bilibili.com",
			Port: 443, IPVersion: "ipv4", IntervalSec: 30, TimeoutMs: 3000,
			LossWarnPct: 2, LatencyWarnMs: 120, Tags: []string{"domestic", "video"}, IsCore: false, Enabled: true,
			Description: "国内视频业务 TCP 建连监测",
		},
		// DNS 解析质量监测
		{
			Name: "阿里DNS UDP解析(A)", GroupName: "国内公共DNS", ProbeType: "dns", Address: "223.5.5.5",
			Port: 53, IPVersion: "ipv4", IntervalSec: 30, TimeoutMs: 3000,
			DNSProtocol: "udp", DNSQueryDomain: "www.baidu.com", DNSRecordType: "A",
			LatencyWarnMs: 100, Tags: []string{"domestic", "dns-udp"}, IsCore: true, Enabled: true,
			Description: "监测阿里公共 DNS UDP A 记录解析耗时与成功率",
		},
		{
			Name: "腾讯DNS UDP解析(A)", GroupName: "国内公共DNS", ProbeType: "dns", Address: "119.29.29.29",
			Port: 53, IPVersion: "ipv4", IntervalSec: 30, TimeoutMs: 3000,
			DNSProtocol: "udp", DNSQueryDomain: "www.qq.com", DNSRecordType: "A",
			LatencyWarnMs: 100, Tags: []string{"domestic", "dns-udp"}, IsCore: false, Enabled: true,
			Description: "监测腾讯 DNSPod UDP A 记录解析质量",
		},
		{
			Name: "阿里DNS DoH解析(A)", GroupName: "国内公共DNS", ProbeType: "dns", Address: "https://dns.alidns.com/dns-query",
			IPVersion: "auto", IntervalSec: 60, TimeoutMs: 4000,
			DNSProtocol: "doh", DNSQueryDomain: "www.taobao.com", DNSRecordType: "A",
			LatencyWarnMs: 200, Tags: []string{"domestic", "dns-doh"}, IsCore: false, Enabled: true,
			Description: "监测 DoH (DNS over HTTPS) 解析质量",
		},
		{
			Name: "Cloudflare DoT解析(A)", GroupName: "国际公共DNS", ProbeType: "dns", Address: "1.1.1.1",
			Port: 853, IPVersion: "ipv4", IntervalSec: 60, TimeoutMs: 5000,
			DNSProtocol: "dot", DNSQueryDomain: "www.apple.com", DNSRecordType: "A",
			LatencyWarnMs: 300, Tags: []string{"international", "dns-dot"}, IsCore: false, Enabled: true,
			Description: "监测 DoT (DNS over TLS) 国际解析质量",
		},
		// HTTP/HTTPS 应用质量监测
		{
			Name: "百度首页 HTTPS", GroupName: "国内互联网", ProbeType: "http", Address: "https://www.baidu.com",
			IPVersion: "auto", IntervalSec: 60, TimeoutMs: 8000,
			HTTPMethod: "GET", HTTPExpectedStatus: 200, HTTPMaxBytes: 131072,
			LatencyWarnMs: 800, Tags: []string{"domestic", "https"}, IsCore: true, Enabled: true,
			Description: "国内 HTTPS 分阶段耗时与证书监控（限制下载 128KB）",
		},
		{
			Name: "Bilibili HTTPS", GroupName: "视频业务", ProbeType: "http", Address: "https://www.bilibili.com",
			IPVersion: "auto", IntervalSec: 60, TimeoutMs: 8000,
			HTTPMethod: "HEAD", HTTPExpectedStatus: 200, HTTPMaxBytes: 65536,
			LatencyWarnMs: 1000, Tags: []string{"domestic", "video"}, IsCore: false, Enabled: true,
			Description: "视频站点应用层响应质量监测",
		},
		{
			Name: "Apple 官网 HTTPS", GroupName: "国际互联网", ProbeType: "http", Address: "https://www.apple.com",
			IPVersion: "auto", IntervalSec: 60, TimeoutMs: 10000,
			HTTPMethod: "HEAD", HTTPExpectedStatus: 200, HTTPMaxBytes: 65536,
			LatencyWarnMs: 1500, Tags: []string{"international", "https"}, IsCore: false, Enabled: true,
			Description: "国际站点 HTTPS 分阶段耗时监测",
		},
		{
			Name: "GitHub HTTPS", GroupName: "国际互联网", ProbeType: "http", Address: "https://github.com",
			IPVersion: "auto", IntervalSec: 60, TimeoutMs: 10000,
			HTTPMethod: "HEAD", HTTPExpectedStatus: 200, HTTPMaxBytes: 65536,
			LatencyWarnMs: 2000, Tags: []string{"international", "https"}, IsCore: false, Enabled: false,
			Description: "候选国际站点，受网络环境影响较大，可按需启用",
		},
	}

	list = append(list, templates...)
	return list
}
