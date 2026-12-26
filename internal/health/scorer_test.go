package health

import (
	"testing"

	"homenet-monitor/internal/model"
)

func TestHealthScoreInsufficientDataNotTreatedAsHealthy(t *testing.T) {
	rep := Calculate(Input{})
	if rep.DataSufficient || rep.Score != nil || rep.Grade != "数据不足" {
		t.Fatalf("empty data must report 数据不足, got %+v", rep)
	}
}

func TestHealthScoreCalculationAndDeduction(t *testing.T) {
	rtt10, jit1 := 10.0, 1.0
	rep := Calculate(Input{
		Targets: map[int64]model.Target{
			1: {ID: 1, GroupName: "国内公共DNS"},
		},
		ICMPMetrics: []model.ICMPMetric{
			{TargetID: 1, Sent: 5, Received: 5, LossRate: 0, AvgRTT: &rtt10, Jitter: &jit1},
			{TargetID: 1, Sent: 5, Received: 5, LossRate: 0, AvgRTT: &rtt10, Jitter: &jit1},
		},
	})
	if !rep.DataSufficient || rep.Score == nil || *rep.Score < 95 || rep.Grade != "优秀" {
		t.Fatalf("expected excellent score >=95, got %+v", rep)
	}
}
