package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"homenet-monitor/internal/model"
)

var icmpIDCounter atomic.Uint32

// ResolveHost resolves address into an IP honoring ipVersion ("auto", "ipv4", "ipv6").
func ResolveHost(ctx context.Context, addr, ipVersion string) (net.IP, string, error) {
	if ip := net.ParseIP(addr); ip != nil {
		isV4 := ip.To4() != nil
		if ipVersion == "ipv4" && !isV4 {
			return nil, "", errors.New("配置了 IPv4 但目标地址为 IPv6")
		}
		if ipVersion == "ipv6" && isV4 {
			return nil, "", errors.New("配置了 IPv6 但目标地址为 IPv4")
		}
		if isV4 {
			return ip.To4(), "ipv4", nil
		}
		return ip, "ipv6", nil
	}

	network := "ip"
	switch ipVersion {
	case "ipv4":
		network = "ip4"
	case "ipv6":
		network = "ip6"
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, network, addr)
	if err != nil {
		return nil, "", fmt.Errorf("DNS 解析失败: %w", err)
	}
	if len(ips) == 0 {
		return nil, "", errors.New("DNS 未返回任何 IP 地址")
	}
	if ipVersion == "auto" {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				return v4, "ipv4", nil
			}
		}
	}
	chosen := ips[0]
	if v4 := chosen.To4(); v4 != nil {
		return v4, "ipv4", nil
	}
	return chosen, "ipv6", nil
}

// RunICMP performs a SmokePing-style multi-packet ICMP echo cycle using pure-Go sockets.
// It tries unprivileged UDP-ICMP first (works on macOS and Linux with ping_group_range),
// and falls back to raw ICMP sockets (works on Linux/Docker with CAP_NET_RAW).
func RunICMP(ctx context.Context, t model.Target) model.ICMPMetric {
	nowMs := time.Now().UnixMilli()
	count := t.PacketCount
	if count <= 0 {
		count = 5
	}
	pktInterval := time.Duration(t.PacketIntervalMs) * time.Millisecond
	if pktInterval <= 0 {
		pktInterval = 200 * time.Millisecond
	}
	timeout := time.Duration(t.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	metric := model.ICMPMetric{
		TargetID:   t.ID,
		TS:         nowMs,
		Sent:       count,
		RTTSamples: []float64{},
	}

	resolveCtx, cancelResolve := context.WithTimeout(ctx, timeout)
	ip, ipVer, err := ResolveHost(resolveCtx, t.Address, t.IPVersion)
	cancelResolve()
	if err != nil {
		metric.IPVersion = t.IPVersion
		if metric.IPVersion == "auto" || metric.IPVersion == "" {
			metric.IPVersion = "ipv4"
		}
		metric.LossRate = 100
		metric.ErrorMsg = err.Error()
		return metric
	}
	metric.ResolvedIP = ip.String()
	metric.IPVersion = ipVer

	conn, isUDP, protoNum, err := openICMPConn(ipVer, t.SourceIP)
	if err != nil {
		metric.LossRate = 100
		metric.ErrorMsg = fmt.Sprintf("创建 ICMP 套接字失败(请检查 CAP_NET_RAW 或 ping_group_range): %v", err)
		return metric
	}
	defer conn.Close()

	var dst net.Addr
	if isUDP {
		dst = &net.UDPAddr{IP: ip}
	} else {
		dst = &net.IPAddr{IP: ip}
	}

	echoID := int((os.Getpid()&0xff)<<8 | int(icmpIDCounter.Add(1)&0xff))
	if echoID == 0 {
		echoID = 1
	}

	rtts := make([]float64, 0, count)
	sentCount := 0
	var lastErr string

sendLoop:
	for seq := 1; seq <= count; seq++ {
		if ctx.Err() != nil {
			break sendLoop
		}
		if seq > 1 {
			timer := time.NewTimer(pktInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				break sendLoop
			case <-timer.C:
			}
		}

		sentCount++
		rtt, err := sendAndRecvOne(ctx, conn, dst, ip, ipVer, isUDP, protoNum, echoID, seq, timeout)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		rtts = append(rtts, round3(rtt))
	}

	if sentCount == 0 {
		sentCount = count
	}
	metric.Sent = sentCount
	metric.Received = len(rtts)
	metric.RTTSamples = rtts
	stats := ComputeCycleStats(sentCount, rtts)
	metric.LossRate = stats.LossRate
	metric.MinRTT = stats.MinRTT
	metric.MaxRTT = stats.MaxRTT
	metric.AvgRTT = stats.AvgRTT
	metric.MedianRTT = stats.MedianRTT
	metric.Jitter = stats.Jitter
	metric.StdDev = stats.StdDev
	if metric.Received == 0 && lastErr != "" {
		metric.ErrorMsg = lastErr
	}
	return metric
}

func openICMPConn(ipVer, sourceIP string) (*icmp.PacketConn, bool, int, error) {
	bindAddr := "0.0.0.0"
	udpNet, rawNet := "udp4", "ip4:icmp"
	protoNum := 1 // ICMPv4
	if ipVer == "ipv6" {
		bindAddr = "::"
		udpNet, rawNet = "udp6", "ip6:ipv6-icmp"
		protoNum = 58 // ICMPv6
	}
	if sourceIP != "" {
		parsed := net.ParseIP(sourceIP)
		if parsed == nil {
			return nil, false, protoNum, fmt.Errorf("无效的源 IP: %s", sourceIP)
		}
		if ipVer == "ipv4" && parsed.To4() == nil {
			return nil, false, protoNum, errors.New("目标为 IPv4 但源 IP 为 IPv6")
		}
		if ipVer == "ipv6" && parsed.To4() != nil {
			return nil, false, protoNum, errors.New("目标为 IPv6 但源 IP 为 IPv4")
		}
		bindAddr = sourceIP
	}

	if c, err := icmp.ListenPacket(udpNet, bindAddr); err == nil {
		return c, true, protoNum, nil
	}
	c, err := icmp.ListenPacket(rawNet, bindAddr)
	if err != nil {
		return nil, false, protoNum, err
	}
	return c, false, protoNum, nil
}

func sendAndRecvOne(
	ctx context.Context,
	conn *icmp.PacketConn,
	dst net.Addr,
	targetIP net.IP,
	ipVer string,
	isUDP bool,
	protoNum int,
	echoID int,
	seq int,
	timeout time.Duration,
) (float64, error) {
	var msgType icmp.Type = ipv4.ICMPTypeEcho
	var replyType icmp.Type = ipv4.ICMPTypeEchoReply
	if ipVer == "ipv6" {
		msgType = ipv6.ICMPTypeEchoRequest
		replyType = ipv6.ICMPTypeEchoReply
	}

	payload := make([]byte, 16)
	binary.BigEndian.PutUint32(payload[0:4], uint32(echoID))
	binary.BigEndian.PutUint32(payload[4:8], uint32(seq))
	binary.BigEndian.PutUint64(payload[8:16], uint64(time.Now().UnixNano()))

	msg := icmp.Message{
		Type: msgType,
		Code: 0,
		Body: &icmp.Echo{
			ID:   echoID,
			Seq:  seq,
			Data: payload,
		},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return 0, err
	}

	start := time.Now()
	deadline := start.Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	if _, err := conn.WriteTo(wb, dst); err != nil {
		return 0, err
	}

	rb := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return 0, err
		}
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0

		rm, err := icmp.ParseMessage(protoNum, rb[:n])
		if err != nil {
			continue
		}
		if rm.Type != replyType {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		if !isUDP && echo.ID != echoID {
			continue
		}
		if echo.Seq != seq {
			continue
		}
		if len(echo.Data) >= 8 {
			pid := int(binary.BigEndian.Uint32(echo.Data[0:4]))
			pseq := int(binary.BigEndian.Uint32(echo.Data[4:8]))
			if pid != echoID || pseq != seq {
				continue
			}
		}
		if !isUDP && peer != nil {
			var peerIP net.IP
			switch p := peer.(type) {
			case *net.IPAddr:
				peerIP = p.IP
			case *net.UDPAddr:
				peerIP = p.IP
			}
			if peerIP != nil && !peerIP.Equal(targetIP) {
				continue
			}
		}
		return elapsed, nil
	}
}
