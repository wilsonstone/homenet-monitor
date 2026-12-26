package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"homenet-monitor/internal/model"
)

type MTRConfig struct {
	TargetID    int64
	TargetName  string
	Address     string
	IPVersion   string // auto, ipv4, ipv6
	Protocol    string // icmp, udp, tcp
	Port        int    // for tcp/udp (default 443/33434)
	MaxHops     int    // default 24
	Rounds      int    // probes per hop, default 4
	TimeoutMs   int    // per probe timeout, default 1200ms
	TriggerType string // manual, scheduled, incident
}

// RunMTR executes an MTR-style multi-round hop-by-hop trace using native Go raw ICMP/UDP/TCP
// sockets (works on Linux/Docker with CAP_NET_RAW), falling back to parameterized system
// traceroute (never shell concatenation) on unprivileged hosts such as non-root macOS.
func RunMTR(ctx context.Context, cfg MTRConfig, prev *model.RouteTrace) model.RouteTrace {
	nowMs := time.Now().UnixMilli()
	if cfg.MaxHops <= 0 || cfg.MaxHops > 32 {
		cfg.MaxHops = 24
	}
	if cfg.Rounds <= 0 || cfg.Rounds > 10 {
		cfg.Rounds = 4
	}
	if cfg.TimeoutMs <= 0 || cfg.TimeoutMs > 5000 {
		cfg.TimeoutMs = 1200
	}
	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto != "icmp" && proto != "udp" && proto != "tcp" {
		proto = "icmp"
	}
	if cfg.TriggerType == "" {
		cfg.TriggerType = "manual"
	}

	tr := model.RouteTrace{
		TargetID:    cfg.TargetID,
		TargetName:  cfg.TargetName,
		Address:     strings.TrimSpace(cfg.Address),
		Protocol:    proto,
		TriggerType: cfg.TriggerType,
		TS:          nowMs,
		Hops:        []model.TraceHop{},
	}

	if tr.Address == "" || strings.ContainsAny(tr.Address, " \t\r\n;|&$`<>\\") {
		tr.ErrorMsg = "目标地址格式不合法"
		return tr
	}

	resCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	dstIP, ipVer, err := ResolveHost(resCtx, tr.Address, cfg.IPVersion)
	cancel()
	if err != nil {
		tr.IPVersion = cfg.IPVersion
		if tr.IPVersion == "" || tr.IPVersion == "auto" {
			tr.IPVersion = "ipv4"
		}
		tr.ErrorMsg = err.Error()
		return tr
	}
	tr.ResolvedIP = dstIP.String()
	tr.IPVersion = ipVer

	// Prefer native Go raw socket MTR (requires CAP_NET_RAW on Linux or root on macOS)
	hops, reached, nativeErr := runNativeMTR(ctx, dstIP, ipVer, proto, cfg.Port, cfg.MaxHops, cfg.Rounds, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if nativeErr != nil {
		// Safe parameterized fallback using resolved numeric IP (zero shell involvement)
		fbHops, fbReached, fbErr := runFallbackTraceroute(ctx, dstIP.String(), ipVer, proto, cfg.MaxHops, cfg.Rounds, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		if fbErr != nil {
			tr.ErrorMsg = fmt.Sprintf("原生 MTR 失败(%v)，回退 traceroute 失败(%v)", nativeErr, fbErr)
			return tr
		}
		hops = fbHops
		reached = fbReached
	}

	// Enrich hops with reverse PTR (short timeout) + local offline ASN/ISP/Geo
	enrichHops(ctx, hops)

	tr.Hops = hops
	tr.TotalHops = len(hops)
	tr.Reached = reached
	if len(hops) > 0 {
		last := hops[len(hops)-1]
		tr.DestAvgMs = last.AvgMs
		tr.DestLossRate = last.LossRate
	}

	// Run anti-false-positive rate-limit detection & historical path diff analysis
	tr.PathSignature = buildPathSignature(tr.Hops)
	tr.Analysis = AnalyzeTrace(&tr, prev)
	tr.PathChanged = tr.Analysis.PathChanged
	return tr
}

func runNativeMTR(
	ctx context.Context,
	dstIP net.IP,
	ipVer string,
	proto string,
	port int,
	maxHops int,
	rounds int,
	timeout time.Duration,
) ([]model.TraceHop, bool, error) {
	rawNet := "ip4:icmp"
	bindAddr := "0.0.0.0"
	protoNum := 1
	if ipVer == "ipv6" {
		rawNet = "ip6:ipv6-icmp"
		bindAddr = "::"
		protoNum = 58
	}

	recvConn, err := icmp.ListenPacket(rawNet, bindAddr)
	if err != nil {
		return nil, false, err
	}
	defer recvConn.Close()

	var p4 *ipv4.PacketConn
	var p6 *ipv6.PacketConn
	if ipVer == "ipv4" {
		p4 = recvConn.IPv4PacketConn()
	} else {
		p6 = recvConn.IPv6PacketConn()
	}

	echoID := int((os.Getpid()&0xff)<<8 | int(icmpIDCounter.Add(1)&0xff))
	if echoID == 0 {
		echoID = 1
	}

	hops := make([]model.TraceHop, 0, maxHops)
	reached := false
	consecutiveSilent := 0

	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		hop := model.TraceHop{
			Hop:        ttl,
			Sent:       rounds,
			RTTSamples: []float64{},
		}
		ipCounts := map[string]int{}
		hopReachedDest := false

		for r := 0; r < rounds; r++ {
			if ctx.Err() != nil {
				break
			}
			seq := ttl*100 + r + 1
			var peerIP string
			var rtt float64
			var isDest bool
			var probeErr error

			switch proto {
			case "udp":
				peerIP, rtt, isDest, probeErr = sendUDPTraceProbe(ctx, recvConn, dstIP, ipVer, protoNum, ttl, 33434+ttl*10+r, timeout)
			case "tcp":
				dstPort := port
				if dstPort <= 0 {
					dstPort = 443
				}
				peerIP, rtt, isDest, probeErr = sendTCPTraceProbe(ctx, recvConn, dstIP, ipVer, protoNum, ttl, dstPort, timeout)
			default:
				peerIP, rtt, isDest, probeErr = sendICMPTraceProbe(ctx, recvConn, p4, p6, dstIP, ipVer, protoNum, echoID, seq, ttl, timeout)
			}

			if probeErr == nil && peerIP != "" {
				hop.Received++
				hop.RTTSamples = append(hop.RTTSamples, round3(rtt))
				ipCounts[peerIP]++
				if isDest || peerIP == dstIP.String() {
					hopReachedDest = true
				}
			}
		}

		// Choose primary IP observed at this hop
		bestCount := 0
		for ip, c := range ipCounts {
			if c > bestCount {
				bestCount = c
				hop.IP = ip
			}
		}

		stats := ComputeCycleStats(hop.Sent, hop.RTTSamples)
		hop.LossRate = stats.LossRate
		hop.MinMs = stats.MinRTT
		hop.AvgMs = stats.AvgRTT
		hop.MaxMs = stats.MaxRTT
		hop.JitterMs = stats.Jitter

		hops = append(hops, hop)

		if hopReachedDest {
			reached = true
			break
		}
		if hop.Received == 0 {
			consecutiveSilent++
			// Stop probing far beyond silent firewall boundary after 5 consecutive silent hops
			if consecutiveSilent >= 5 && ttl >= 10 {
				break
			}
		} else {
			consecutiveSilent = 0
		}
	}

	// Trim trailing all-silent hops when destination was not reached
	for len(hops) > 1 && hops[len(hops)-1].Received == 0 && !reached {
		hops = hops[:len(hops)-1]
	}
	return hops, reached, nil
}

func sendICMPTraceProbe(
	ctx context.Context,
	conn *icmp.PacketConn,
	p4 *ipv4.PacketConn,
	p6 *ipv6.PacketConn,
	dstIP net.IP,
	ipVer string,
	protoNum int,
	echoID int,
	seq int,
	ttl int,
	timeout time.Duration,
) (string, float64, bool, error) {
	if ipVer == "ipv4" && p4 != nil {
		if err := p4.SetTTL(ttl); err != nil {
			return "", 0, false, err
		}
	} else if ipVer == "ipv6" && p6 != nil {
		if err := p6.SetHopLimit(ttl); err != nil {
			return "", 0, false, err
		}
	}

	var msgType icmp.Type = ipv4.ICMPTypeEcho
	var replyType icmp.Type = ipv4.ICMPTypeEchoReply
	var teType icmp.Type = ipv4.ICMPTypeTimeExceeded
	if ipVer == "ipv6" {
		msgType = ipv6.ICMPTypeEchoRequest
		replyType = ipv6.ICMPTypeEchoReply
		teType = ipv6.ICMPTypeTimeExceeded
	}

	payload := make([]byte, 12)
	binary.BigEndian.PutUint32(payload[0:4], uint32(echoID))
	binary.BigEndian.PutUint32(payload[4:8], uint32(seq))
	binary.BigEndian.PutUint32(payload[8:12], uint32(ttl))

	wb, err := (&icmp.Message{
		Type: msgType,
		Code: 0,
		Body: &icmp.Echo{ID: echoID, Seq: seq, Data: payload},
	}).Marshal(nil)
	if err != nil {
		return "", 0, false, err
	}

	start := time.Now()
	deadline := start.Add(timeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
		deadline = cd
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.WriteTo(wb, &net.IPAddr{IP: dstIP}); err != nil {
		return "", 0, false, err
	}

	rb := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return "", 0, false, ctx.Err()
		}
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return "", 0, false, err
		}
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		rm, err := icmp.ParseMessage(protoNum, rb[:n])
		if err != nil {
			continue
		}
		peerIP := extractPeerIP(peer)

		if rm.Type == replyType {
			if echo, ok := rm.Body.(*icmp.Echo); ok && echo.ID == echoID && echo.Seq == seq {
				return peerIP, elapsed, true, nil
			}
		} else if rm.Type == teType {
			if te, ok := rm.Body.(*icmp.TimeExceeded); ok && matchesEmbeddedICMP(te.Data, ipVer, echoID, seq) {
				return peerIP, elapsed, false, nil
			}
		}
	}
}

func sendUDPTraceProbe(
	ctx context.Context,
	recvConn *icmp.PacketConn,
	dstIP net.IP,
	ipVer string,
	protoNum int,
	ttl int,
	dstPort int,
	timeout time.Duration,
) (string, float64, bool, error) {
	udpNet := "udp4"
	if ipVer == "ipv6" {
		udpNet = "udp6"
	}
	uconn, err := net.DialUDP(udpNet, nil, &net.UDPAddr{IP: dstIP, Port: dstPort})
	if err != nil {
		return "", 0, false, err
	}
	defer uconn.Close()

	if ipVer == "ipv4" {
		if err := ipv4.NewConn(uconn).SetTTL(ttl); err != nil {
			return "", 0, false, err
		}
	} else {
		if err := ipv6.NewConn(uconn).SetHopLimit(ttl); err != nil {
			return "", 0, false, err
		}
	}

	start := time.Now()
	deadline := start.Add(timeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
		deadline = cd
	}
	_ = recvConn.SetDeadline(deadline)
	if _, err := uconn.Write([]byte("homenet-mtr-udp")); err != nil {
		return "", 0, false, err
	}

	var teType icmp.Type = ipv4.ICMPTypeTimeExceeded
	var unreachType icmp.Type = ipv4.ICMPTypeDestinationUnreachable
	if ipVer == "ipv6" {
		teType = ipv6.ICMPTypeTimeExceeded
		unreachType = ipv6.ICMPTypeDestinationUnreachable
	}

	rb := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return "", 0, false, ctx.Err()
		}
		n, peer, err := recvConn.ReadFrom(rb)
		if err != nil {
			return "", 0, false, err
		}
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		rm, err := icmp.ParseMessage(protoNum, rb[:n])
		if err != nil {
			continue
		}
		peerIP := extractPeerIP(peer)
		if rm.Type == teType {
			if te, ok := rm.Body.(*icmp.TimeExceeded); ok && matchesEmbeddedUDPPort(te.Data, ipVer, dstPort) {
				return peerIP, elapsed, false, nil
			}
		} else if rm.Type == unreachType {
			if du, ok := rm.Body.(*icmp.DstUnreach); ok && matchesEmbeddedUDPPort(du.Data, ipVer, dstPort) {
				return peerIP, elapsed, true, nil
			}
		}
	}
}

func sendTCPTraceProbe(
	ctx context.Context,
	recvConn *icmp.PacketConn,
	dstIP net.IP,
	ipVer string,
	protoNum int,
	ttl int,
	dstPort int,
	timeout time.Duration,
) (string, float64, bool, error) {
	dialNet := "tcp4"
	if ipVer == "ipv6" {
		dialNet = "tcp6"
	}
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var setErr error
			_ = c.Control(func(fd uintptr) {
				if ipVer == "ipv6" {
					setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
				} else {
					setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
				}
			})
			return setErr
		},
	}

	start := time.Now()
	type tcpRes struct {
		reached bool
		rtt     float64
		err     error
	}
	resCh := make(chan tcpRes, 1)
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	go func() {
		conn, err := dialer.DialContext(dCtx, dialNet, net.JoinHostPort(dstIP.String(), strconv.Itoa(dstPort)))
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		if err == nil {
			_ = conn.Close()
			resCh <- tcpRes{reached: true, rtt: elapsed}
			return
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			resCh <- tcpRes{reached: true, rtt: elapsed}
			return
		}
		resCh <- tcpRes{err: err}
	}()

	var teType icmp.Type = ipv4.ICMPTypeTimeExceeded
	if ipVer == "ipv6" {
		teType = ipv6.ICMPTypeTimeExceeded
	}

	_ = recvConn.SetDeadline(start.Add(timeout))
	icmpCh := make(chan struct {
		ip  string
		rtt float64
	}, 1)
	icmpDone := make(chan struct{})

	go func() {
		defer close(icmpDone)
		rb := make([]byte, 1500)
		for {
			n, peer, err := recvConn.ReadFrom(rb)
			if err != nil {
				return
			}
			elapsed := float64(time.Since(start).Microseconds()) / 1000.0
			rm, err := icmp.ParseMessage(protoNum, rb[:n])
			if err != nil || rm.Type != teType {
				continue
			}
			if te, ok := rm.Body.(*icmp.TimeExceeded); ok && matchesEmbeddedUDPPort(te.Data, ipVer, dstPort) {
				icmpCh <- struct {
					ip  string
					rtt float64
				}{ip: extractPeerIP(peer), rtt: elapsed}
				return
			}
		}
	}()

	stopReader := func() {
		_ = recvConn.SetDeadline(time.Now())
		<-icmpDone
	}

	select {
	case tr := <-resCh:
		if tr.reached {
			stopReader()
			return dstIP.String(), tr.rtt, true, nil
		}
		select {
		case ic := <-icmpCh:
			stopReader()
			return ic.ip, ic.rtt, false, nil
		case <-time.After(150 * time.Millisecond):
			stopReader()
			return "", 0, false, tr.err
		}
	case ic := <-icmpCh:
		cancel()
		stopReader()
		return ic.ip, ic.rtt, false, nil
	case <-dCtx.Done():
		stopReader()
		return "", 0, false, dCtx.Err()
	}
}

func matchesEmbeddedICMP(data []byte, ipVer string, echoID, seq int) bool {
	hdrLen := 20
	if ipVer == "ipv4" {
		if len(data) < 28 {
			return false
		}
		hdrLen = int(data[0]&0x0f) * 4
	} else {
		hdrLen = 40
	}
	if len(data) < hdrLen+8 {
		return false
	}
	icmpHdr := data[hdrLen:]
	id := int(binary.BigEndian.Uint16(icmpHdr[4:6]))
	sq := int(binary.BigEndian.Uint16(icmpHdr[6:8]))
	return id == echoID && sq == seq
}

func matchesEmbeddedUDPPort(data []byte, ipVer string, dstPort int) bool {
	hdrLen := 20
	if ipVer == "ipv4" {
		if len(data) < 28 {
			return false
		}
		hdrLen = int(data[0]&0x0f) * 4
	} else {
		hdrLen = 40
	}
	if len(data) < hdrLen+4 {
		return false
	}
	// Both UDP and TCP headers put destination port at bytes [2:4]
	dp := int(binary.BigEndian.Uint16(data[hdrLen+2 : hdrLen+4]))
	return dp == dstPort
}

func extractPeerIP(peer net.Addr) string {
	switch p := peer.(type) {
	case *net.IPAddr:
		return p.IP.String()
	case *net.UDPAddr:
		return p.IP.String()
	}
	return ""
}

var (
	hopLineRe = regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)
	msValRe   = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*ms`)
)

// runFallbackTraceroute runs system traceroute/traceroute6 using strictly validated numeric IP
// arguments (NEVER sh -c) when raw ICMP socket creation is denied (e.g. non-root macOS).
func runFallbackTraceroute(ctx context.Context, numericIP, ipVer, proto string, maxHops, rounds int, timeout time.Duration) ([]model.TraceHop, bool, error) {
	if net.ParseIP(numericIP) == nil {
		return nil, false, errors.New("invalid numeric IP for traceroute")
	}
	bin := "traceroute"
	args := []string{"-n", "-m", strconv.Itoa(maxHops), "-q", strconv.Itoa(min(rounds, 3)), "-w", strconv.Itoa(max(int(timeout.Seconds()), 1))}
	if ipVer == "ipv6" {
		if runtime.GOOS == "darwin" {
			bin = "traceroute6"
		} else {
			args = append([]string{"-6"}, args...)
		}
	} else if proto == "icmp" && runtime.GOOS != "windows" {
		args = append(args, "-I")
	}
	args = append(args, numericIP)

	cmdCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, bin, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return nil, false, err
	}

	hops := make([]model.TraceHop, 0, maxHops)
	reached := false
	q := min(rounds, 3)

	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		m := hopLineRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		hopNum, _ := strconv.Atoi(m[1])
		rest := m[2]
		hop := model.TraceHop{Hop: hopNum, Sent: q, RTTSamples: []float64{}}

		for _, tok := range strings.Fields(rest) {
			clean := strings.Trim(tok, "()")
			if net.ParseIP(clean) != nil {
				hop.IP = clean
				break
			}
		}
		for _, mm := range msValRe.FindAllStringSubmatch(rest, -1) {
			if v, e := strconv.ParseFloat(mm[1], 64); e == nil {
				hop.RTTSamples = append(hop.RTTSamples, round3(v))
			}
		}
		hop.Received = len(hop.RTTSamples)
		if hop.Received > hop.Sent {
			hop.Sent = hop.Received
		}
		stats := ComputeCycleStats(hop.Sent, hop.RTTSamples)
		hop.LossRate = stats.LossRate
		hop.MinMs = stats.MinRTT
		hop.AvgMs = stats.AvgRTT
		hop.MaxMs = stats.MaxRTT
		hop.JitterMs = stats.Jitter
		hops = append(hops, hop)
		if hop.IP == numericIP {
			reached = true
		}
	}
	if len(hops) == 0 {
		return nil, false, errors.New("traceroute 未返回有效跳数输出")
	}
	return hops, reached, nil
}

func enrichHops(ctx context.Context, hops []model.TraceHop) {
	for i := range hops {
		if hops[i].IP == "" {
			hops[i].ASN = "未知"
			hops[i].ISP = "未知"
			hops[i].Geo = "未知"
			continue
		}
		info := LookupOfflineASN(hops[i].IP)
		hops[i].ASN = info.ASN
		hops[i].ISP = info.ISP
		hops[i].Geo = info.Geo

		// Quick reverse DNS lookup with tight 250ms timeout so MTR doesn't stall
		rCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		names, err := net.DefaultResolver.LookupAddr(rCtx, hops[i].IP)
		cancel()
		if err == nil && len(names) > 0 {
			hops[i].Hostname = strings.TrimSuffix(names[0], ".")
		}
	}
}

func buildPathSignature(hops []model.TraceHop) string {
	parts := make([]string, 0, len(hops))
	for _, h := range hops {
		if h.IP == "" {
			parts = append(parts, "*")
		} else {
			parts = append(parts, h.IP)
		}
	}
	return strings.Join(parts, ">")
}

// AnalyzeTrace evaluates intermediate ICMP rate-limiting (preventing false loss diagnosis),
// latency jump segments, cross-ISP boundaries, detours, and historical path changes.
func AnalyzeTrace(cur *model.RouteTrace, prev *model.RouteTrace) model.TraceAnalysis {
	ana := model.TraceAnalysis{
		ASNPath:         []string{},
		Reasons:         []string{},
		CounterEvidence: []string{},
		Confidence:      70,
	}
	if len(cur.Hops) == 0 {
		ana.Confidence = 0
		return ana
	}

	// 1. Intermediate hop ICMP rate-limiting check (CRITICAL anti-false-positive rule):
	// If hop i shows packet loss, check minimum loss among all responsive subsequent hops j > i.
	// If subsequent hops have <=5% loss (or <= cur.Hops[i].LossRate - 20%), mark hop i as rate-limited!
	for i := 0; i < len(cur.Hops)-1; i++ {
		if cur.Hops[i].LossRate <= 0 {
			continue
		}
		minDownstreamLoss := 101.0
		downstreamAlive := false
		for j := i + 1; j < len(cur.Hops); j++ {
			if cur.Hops[j].Received > 0 {
				downstreamAlive = true
				if cur.Hops[j].LossRate < minDownstreamLoss {
					minDownstreamLoss = cur.Hops[j].LossRate
				}
			}
		}
		if downstreamAlive && (minDownstreamLoss <= 5.0 || cur.Hops[i].LossRate-minDownstreamLoss >= 20.0) {
			cur.Hops[i].RateLimitedSuspect = true
			cur.Hops[i].RateLimitReason = fmt.Sprintf("第 %d 跳丢包 %.0f%%，但后续节点最低丢包仅 %.0f%%，属于典型中间路由器控制面 ICMP 限速/禁回包，不判定为转发丢包",
				cur.Hops[i].Hop, cur.Hops[i].LossRate, minDownstreamLoss)
			ana.CounterEvidence = append(ana.CounterEvidence, cur.Hops[i].RateLimitReason)
		}
	}

	// 2. Build deduplicated public ASN path & detect cross-ISP / detour
	seenASN := map[string]bool{}
	chinaISPs := map[string]bool{}
	hasForeign := false
	for _, h := range cur.Hops {
		if h.ASN == "" || h.ASN == "未知" || h.ASN == "PRIVATE" || h.ASN == "LOCAL" || h.ASN == "CGNAT" || h.ASN == "LINK-LOCAL" {
			continue
		}
		if !seenASN[h.ASN] {
			seenASN[h.ASN] = true
			ana.ASNPath = append(ana.ASNPath, h.ASN)
		}
		if isChinaISP(h.ASN) {
			chinaISPs[h.ASN] = true
		}
		if isForeignTransit(h.ASN) {
			hasForeign = true
		}
	}

	if len(chinaISPs) >= 2 {
		ana.CrossISPSuspected = true
		ana.Reasons = append(ana.Reasons, fmt.Sprintf("路径经过多个不同国内运营商自治域 (%s)，存在跨网互联特征", strings.Join(ana.ASNPath, " → ")))
	}

	// 3. Detect significant persistent latency jump segment (>40ms jump that remains elevated through dest)
	var prevAvg *float64
	var destAvg float64
	if cur.DestAvgMs != nil {
		destAvg = *cur.DestAvgMs
	}
	for _, h := range cur.Hops {
		if h.AvgMs == nil {
			continue
		}
		if prevAvg != nil {
			jump := *h.AvgMs - *prevAvg
			// Only flag jump if >= 40ms AND destination latency is also at least as high (rules out single-hop control-plane slow reply)
			if jump >= 40.0 && (destAvg == 0 || destAvg >= *prevAvg+30.0) {
				if jump > ana.LatencyJumpMs {
					ana.LatencyJumpMs = round2(jump)
					ana.LatencyJumpHop = h.Hop
				}
			}
		}
		v := *h.AvgMs
		prevAvg = &v
	}
	if ana.LatencyJumpHop > 0 {
		ana.Reasons = append(ana.Reasons, fmt.Sprintf("第 %d 跳起时延跃升 +%.1f ms（且后续节点维持高时延），疑似该区段存在远距离跨区/跨网或拥塞", ana.LatencyJumpHop, ana.LatencyJumpMs))
	}

	// 4. Historical path comparison against previous trace
	if prev != nil && len(prev.Hops) > 0 {
		ana.HopCountDelta = len(cur.Hops) - len(prev.Hops)
		if cur.PathSignature != prev.PathSignature {
			// Ignore pure "*" differences if all responsive IPs match
			if responsiveSignature(cur.Hops) != responsiveSignature(prev.Hops) {
				ana.PathChanged = true
				ana.Reasons = append(ana.Reasons, fmt.Sprintf("路由路径与上次记录发生变化（跳数变化 %+d）", ana.HopCountDelta))
				ana.Confidence = 80
			} else {
				ana.CounterEvidence = append(ana.CounterEvidence, "仅静默跳(*)有细微差异，实际响应节点 IP 序列未变化")
			}
		}
		if strings.Join(ana.ASNPath, ">") != strings.Join(prev.Analysis.ASNPath, ">") && len(ana.ASNPath) > 0 && len(prev.Analysis.ASNPath) > 0 {
			ana.ASNPathChanged = true
			ana.Reasons = append(ana.Reasons, fmt.Sprintf("ASN 路径变化：%s → %s", strings.Join(prev.Analysis.ASNPath, "→"), strings.Join(ana.ASNPath, "→")))
			ana.Confidence = 85
		}
		if ana.HopCountDelta >= 4 && cur.DestAvgMs != nil && prev.DestAvgMs != nil && (*cur.DestAvgMs-*prev.DestAvgMs) >= 35 {
			ana.DetourSuspected = true
			ana.Reasons = append(ana.Reasons, fmt.Sprintf("跳数显著增加 (+%d) 且终点时延上升 +%.1f ms，疑似路由异常绕行", ana.HopCountDelta, *cur.DestAvgMs-*prev.DestAvgMs))
		}
	}

	// Domestic destination traversing foreign transit ASN -> detour suspected
	destInfo := LookupOfflineASN(cur.ResolvedIP)
	if destInfo.Geo == "中国" && hasForeign && destAvg > 80 {
		ana.DetourSuspected = true
		ana.Reasons = append(ana.Reasons, "国内目标路径中出现国际骨干 ASN 且时延 >80ms，疑似存在异常绕行")
	}

	if len(ana.Reasons) == 0 {
		ana.Reasons = append(ana.Reasons, "当前路径未检测到明显异常跳变或路径漂移")
	}
	ana.CounterEvidence = append(ana.CounterEvidence, "提示：Traceroute/MTR 仅反映去程路径，回程路由差异与 ECMP 负载均衡可能影响单跳观测")
	ana.Confidence = int(math.Min(95, float64(ana.Confidence)))
	return ana
}

func responsiveSignature(hops []model.TraceHop) string {
	ips := make([]string, 0, len(hops))
	for _, h := range hops {
		if h.IP != "" {
			ips = append(ips, h.IP)
		}
	}
	return strings.Join(ips, ">")
}
