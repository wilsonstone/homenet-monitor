package probe

import (
	"net"
)

type OfflineASNInfo struct {
	ASN string
	ISP string
	Geo string
}

type cidrEntry struct {
	net  *net.IPNet
	info OfflineASNInfo
}

var offlineCIDRs []cidrEntry

func init() {
	// Built-in offline CIDR prefixes covering private/CGNAT ranges, major China ISPs,
	// domestic cloud/DNS, and major international transit/DNS prefixes.
	// Unmatched public IPs strictly return "未知" (never fabricated).
	raw := []struct {
		cidr string
		asn  string
		isp  string
		geo  string
	}{
		// Local & Private
		{"127.0.0.0/8", "LOCAL", "本机回环", "本地"},
		{"::1/128", "LOCAL", "本机回环", "本地"},
		{"10.0.0.0/8", "PRIVATE", "局域网/内网", "本地内网"},
		{"172.16.0.0/12", "PRIVATE", "局域网/内网", "本地内网"},
		{"192.168.0.0/16", "PRIVATE", "家庭局域网", "本地内网"},
		{"100.64.0.0/10", "CGNAT", "运营商内网/CGNAT", "运营商接入"},
		{"198.18.0.0/15", "TUN/BENCH", "虚拟网卡/透明代理(TUN)", "本地虚拟接口"},
		{"fc00::/7", "PRIVATE", "IPv6 局域网(ULA)", "本地内网"},
		{"fe80::/10", "LINK-LOCAL", "IPv6 链路本地", "本地链路"},

		// Major China DNS & Cloud
		{"223.5.5.0/24", "AS37963", "阿里云公共DNS", "中国"},
		{"223.6.6.0/24", "AS37963", "阿里云公共DNS", "中国"},
		{"2400:3200::/32", "AS37963", "阿里云 IPv6", "中国"},
		{"119.29.29.0/24", "AS45090", "腾讯 DNSPod", "中国"},
		{"114.114.114.0/24", "AS4134", "114DNS (电信多线)", "中国"},
		{"180.76.76.0/24", "AS55967", "百度公共DNS", "中国"},

		// China Telecom (AS4134 ChinaNet & AS4809 CN2)
		{"59.43.0.0/16", "AS4809", "中国电信 CN2", "中国"},
		{"202.97.0.0/16", "AS4134", "中国电信骨干网(163)", "中国"},
		{"113.64.0.0/10", "AS4134", "中国电信", "中国"},
		{"114.80.0.0/12", "AS4134", "中国电信", "中国"},
		{"116.224.0.0/12", "AS4134", "中国电信", "中国"},
		{"118.112.0.0/12", "AS4134", "中国电信", "中国"},
		{"121.224.0.0/12", "AS4134", "中国电信", "中国"},
		{"125.64.0.0/11", "AS4134", "中国电信", "中国"},
		{"180.96.0.0/11", "AS4134", "中国电信", "中国"},
		{"183.128.0.0/11", "AS4134", "中国电信", "中国"},
		{"218.0.0.0/11", "AS4134", "中国电信", "中国"},
		{"222.64.0.0/11", "AS4134", "中国电信", "中国"},
		{"240e::/20", "AS4134", "中国电信 IPv6", "中国"},

		// China Unicom (AS4837 & AS9929)
		{"219.158.0.0/16", "AS4837", "中国联通骨干网(169)", "中国"},
		{"218.105.0.0/16", "AS9929", "中国联通 A网(9929)", "中国"},
		{"112.64.0.0/11", "AS4837", "中国联通", "中国"},
		{"113.128.0.0/11", "AS4837", "中国联通", "中国"},
		{"123.112.0.0/12", "AS4837", "中国联通", "中国"},
		{"124.64.0.0/11", "AS4837", "中国联通", "中国"},
		{"125.32.0.0/12", "AS4837", "中国联通", "中国"},
		{"221.0.0.0/11", "AS4837", "中国联通", "中国"},
		{"2408::/20", "AS4837", "中国联通 IPv6", "中国"},

		// China Mobile (AS9808 & AS58453 CMI)
		{"221.176.0.0/13", "AS9808", "中国移动骨干网(CMNET)", "中国"},
		{"221.183.0.0/16", "AS9808", "中国移动骨干网(CMNET)", "中国"},
		{"223.120.0.0/16", "AS58453", "中国移动国际(CMI)", "香港/国际"},
		{"111.0.0.0/10", "AS9808", "中国移动", "中国"},
		{"117.128.0.0/10", "AS9808", "中国移动", "中国"},
		{"120.192.0.0/10", "AS9808", "中国移动", "中国"},
		{"183.192.0.0/10", "AS9808", "中国移动", "中国"},
		{"2409::/20", "AS9808", "中国移动 IPv6", "中国"},

		// Major International DNS & Services
		{"1.1.1.0/24", "AS13335", "Cloudflare", "国际(Anycast)"},
		{"1.0.0.0/24", "AS13335", "Cloudflare", "国际(Anycast)"},
		{"2606:4700::/32", "AS13335", "Cloudflare IPv6", "国际(Anycast)"},
		{"8.8.8.0/24", "AS15169", "Google", "国际(Anycast)"},
		{"8.8.4.0/24", "AS15169", "Google", "国际(Anycast)"},
		{"2001:4860::/32", "AS15169", "Google IPv6", "国际(Anycast)"},
		{"9.9.9.0/24", "AS19281", "Quad9", "国际(Anycast)"},
		{"17.0.0.0/8", "AS714", "Apple", "美国/国际"},
		{"140.82.112.0/20", "AS36459", "GitHub", "美国/国际"},
		{"20.0.0.0/8", "AS8075", "Microsoft Azure", "国际"},
		{"104.16.0.0/12", "AS13335", "Cloudflare", "国际(Anycast)"},
		{"172.64.0.0/13", "AS13335", "Cloudflare", "国际(Anycast)"},
		{"129.250.0.0/16", "AS2914", "NTT Global Transit", "国际骨干"},
		{"64.125.0.0/16", "AS6461", "Zayo Transit", "国际骨干"},
		{"4.68.0.0/14", "AS3356", "Lumen/Level3 Transit", "国际骨干"},
		{"62.115.0.0/16", "AS1299", "Arelion/Telia Transit", "国际骨干"},
	}
	for _, r := range raw {
		_, ipn, err := net.ParseCIDR(r.cidr)
		if err == nil {
			offlineCIDRs = append(offlineCIDRs, cidrEntry{
				net:  ipn,
				info: OfflineASNInfo{ASN: r.asn, ISP: r.isp, Geo: r.geo},
			})
		}
	}
}

// LookupOfflineASN resolves IP metadata strictly from local offline tables (zero external calls).
func LookupOfflineASN(ipStr string) OfflineASNInfo {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return OfflineASNInfo{ASN: "未知", ISP: "未知", Geo: "未知"}
	}
	for _, e := range offlineCIDRs {
		if e.net.Contains(ip) {
			return e.info
		}
	}
	return OfflineASNInfo{ASN: "未知", ISP: "未知", Geo: "未知"}
}

func isChinaISP(asn string) bool {
	switch asn {
	case "AS4134", "AS4809", "AS4837", "AS9929", "AS9808":
		return true
	}
	return false
}

func isForeignTransit(asn string) bool {
	switch asn {
	case "AS2914", "AS6461", "AS3356", "AS1299", "AS13335", "AS15169":
		return true
	}
	return false
}
