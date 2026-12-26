package probe

import (
	"math"
	"sort"

	"homenet-monitor/internal/model"
)

// CycleStats holds the exact statistics for a single multi-packet ICMP cycle.
//
// Mathematical definitions:
//   - LossRate: (sent - received) / sent * 100
//   - Min/Max/Avg: computed over successful RTT samples only (nil if received == 0)
//   - Median: exact median of sorted successful RTT samples
//   - Jitter: mean of |RTT[i] - RTT[i-1]| across adjacent *successful* samples in send order;
//     timed-out packets are omitted from RTT pairs and captured by LossRate/ConsecutiveLoss.
//   - StdDev: population standard deviation sqrt(sum((r_i - mean)^2) / k) for k >= 2.
type CycleStats struct {
	MinRTT    *float64
	MaxRTT    *float64
	AvgRTT    *float64
	MedianRTT *float64
	Jitter    *float64
	StdDev    *float64
	LossRate  float64
}

func ComputeCycleStats(sent int, rttsInOrder []float64) CycleStats {
	var cs CycleStats
	if sent <= 0 {
		return cs
	}
	k := len(rttsInOrder)
	cs.LossRate = round2(float64(sent-k) / float64(sent) * 100.0)
	if k == 0 {
		return cs
	}

	// Jitter must use original chronological send order of successful packets.
	var jitterVal float64
	if k >= 2 {
		var diffSum float64
		for i := 1; i < k; i++ {
			diffSum += math.Abs(rttsInOrder[i] - rttsInOrder[i-1])
		}
		jitterVal = round3(diffSum / float64(k-1))
	} else {
		jitterVal = 0
	}

	sorted := make([]float64, k)
	copy(sorted, rttsInOrder)
	sort.Float64s(sorted)

	var sum float64
	for _, v := range sorted {
		sum += v
	}
	avg := sum / float64(k)

	var sd float64
	if k >= 2 {
		var sq float64
		for _, v := range sorted {
			d := v - avg
			sq += d * d
		}
		sd = math.Sqrt(sq / float64(k))
	}

	minV := round3(sorted[0])
	maxV := round3(sorted[k-1])
	avgV := round3(avg)
	medV := round3(PercentileSorted(sorted, 50))
	sdV := round3(sd)

	cs.MinRTT = &minV
	cs.MaxRTT = &maxV
	cs.AvgRTT = &avgV
	cs.MedianRTT = &medV
	cs.Jitter = &jitterVal
	cs.StdDev = &sdV
	return cs
}

// PercentileSorted computes the p-th percentile (0..100) using linear interpolation
// on an already ascending-sorted non-empty slice.
func PercentileSorted(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 || p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[n-1]
	}
	rank := (p / 100.0) * float64(n-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

// ComputeICMPWindowSummary calculates accurate multi-cycle window statistics
// by pooling ALL raw RTT samples across cycles to compute exact Median, P95, and P99.
// It NEVER averages per-cycle percentiles.
func ComputeICMPWindowSummary(rows []model.ICMPMetric) model.ICMPWindowSummary {
	var out model.ICMPWindowSummary
	if len(rows) == 0 {
		return out
	}
	out.SampleCycles = len(rows)

	allRTTs := make([]float64, 0, len(rows)*5)
	var jitterSum float64
	var jitterCount int

	for _, r := range rows {
		out.TotalPackets += r.Sent
		out.ReceivedPackets += r.Received
		if r.Received > 0 {
			out.SuccessCycles++
		}
		if len(r.RTTSamples) > 0 {
			allRTTs = append(allRTTs, r.RTTSamples...)
		} else if r.AvgRTT != nil && r.Received > 0 {
			// Fallback only if legacy row lacked raw samples
			allRTTs = append(allRTTs, *r.AvgRTT)
		}
		if r.Jitter != nil && r.Received >= 2 {
			jitterSum += *r.Jitter
			jitterCount++
		}
	}

	avail := round2(float64(out.SuccessCycles) / float64(out.SampleCycles) * 100.0)
	out.Availability = &avail

	if out.TotalPackets > 0 {
		loss := round2(float64(out.TotalPackets-out.ReceivedPackets) / float64(out.TotalPackets) * 100.0)
		out.LossRate = &loss
	}

	out.DataSufficient = out.SampleCycles >= 3

	if len(allRTTs) > 0 {
		sort.Float64s(allRTTs)
		var sum float64
		for _, v := range allRTTs {
			sum += v
		}
		avg := sum / float64(len(allRTTs))
		var sq float64
		for _, v := range allRTTs {
			d := v - avg
			sq += d * d
		}
		sd := math.Sqrt(sq / float64(len(allRTTs)))

		minV := round3(allRTTs[0])
		maxV := round3(allRTTs[len(allRTTs)-1])
		avgV := round3(avg)
		medV := round3(PercentileSorted(allRTTs, 50))
		p95V := round3(PercentileSorted(allRTTs, 95))
		p99V := round3(PercentileSorted(allRTTs, 99))
		sdV := round3(sd)

		out.MinRTT = &minV
		out.MaxRTT = &maxV
		out.AvgRTT = &avgV
		out.MedianRTT = &medV
		out.P95RTT = &p95V
		out.P99RTT = &p99V
		out.StdDev = &sdV
	}

	if jitterCount > 0 {
		j := round3(jitterSum / float64(jitterCount))
		out.AvgJitter = &j
	}
	return out
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
