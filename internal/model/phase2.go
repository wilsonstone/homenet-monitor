package model

// --- Phase 2: Routing / MTR & Path Analysis ---

type TraceHop struct {
	Hop                int       `json:"hop"`
	IP                 string    `json:"ip"`
	Hostname           string    `json:"hostname"`
	ASN                string    `json:"asn"`
	ISP                string    `json:"isp"`
	Geo                string    `json:"geo"`
	Sent               int       `json:"sent"`
	Received           int       `json:"received"`
	LossRate           float64   `json:"loss_rate"`
	MinMs              *float64  `json:"min_ms"`
	AvgMs              *float64  `json:"avg_ms"`
	MaxMs              *float64  `json:"max_ms"`
	JitterMs           *float64  `json:"jitter_ms"`
	RTTSamples         []float64 `json:"rtt_samples,omitempty"`
	RateLimitedSuspect bool      `json:"rate_limited_suspected"`
	RateLimitReason    string    `json:"rate_limit_reason,omitempty"`
}

type TraceAnalysis struct {
	PathChanged       bool     `json:"path_changed"`
	HopCountDelta     int      `json:"hop_count_delta"`
	ASNPathChanged    bool     `json:"asn_path_changed"`
	CrossISPSuspected bool     `json:"cross_isp_suspected"`
	DetourSuspected   bool     `json:"detour_suspected"`
	LatencyJumpHop    int      `json:"latency_jump_hop"`
	LatencyJumpMs     float64  `json:"latency_jump_ms"`
	ASNPath           []string `json:"asn_path"`
	Confidence        int      `json:"confidence"`
	Reasons           []string `json:"reasons"`
	CounterEvidence   []string `json:"counter_evidence"`
}

type RouteTrace struct {
	ID            int64         `json:"id"`
	TargetID      int64         `json:"target_id"`
	TargetName    string        `json:"target_name"`
	Address       string        `json:"address"`
	ResolvedIP    string        `json:"resolved_ip"`
	IPVersion     string        `json:"ip_version"`   // ipv4, ipv6
	Protocol      string        `json:"protocol"`     // icmp, tcp, udp
	TriggerType   string        `json:"trigger_type"` // manual, scheduled, incident
	TS            int64         `json:"ts"`
	TotalHops     int           `json:"total_hops"`
	Reached       bool          `json:"reached"`
	DestAvgMs     *float64      `json:"dest_avg_ms"`
	DestLossRate  float64       `json:"dest_loss_rate"`
	PathSignature string        `json:"path_signature"`
	PathChanged   bool          `json:"path_changed"`
	Hops          []TraceHop    `json:"hops"`
	Analysis      TraceAnalysis `json:"analysis"`
	ErrorMsg      string        `json:"error_msg,omitempty"`
}

// --- Phase 2: Incident Forensics Bundle ---

type IncidentForensics struct {
	ID               int64            `json:"id"`
	IncidentID       int64            `json:"incident_id"`
	EventCode        string           `json:"event_code"`
	CapturedAt       int64            `json:"captured_at"`
	PostCapturedAt   *int64           `json:"post_captured_at,omitempty"`
	GatewayStatus    map[string]any   `json:"gateway_status"`
	SystemSnapshot   map[string]any   `json:"system_snapshot"`
	NICSnapshot      []map[string]any `json:"nic_snapshot"`
	RouteTable       []string         `json:"route_table"`
	DNSChecks        []DNSMetric      `json:"dns_checks"`
	MTRTraces        []RouteTrace     `json:"mtr_traces"`
	IPv4OK           bool             `json:"ipv4_ok"`
	IPv6OK           bool             `json:"ipv6_ok"`
	PreMetricsCount  int              `json:"pre_metrics_count"`
	DuringCount      int              `json:"during_metrics_count"`
	PostMetricsCount int              `json:"post_metrics_count"`
	PreMetrics       []ICMPMetric     `json:"pre_metrics,omitempty"`
	DuringMetrics    []ICMPMetric     `json:"during_metrics,omitempty"`
	PostMetrics      []ICMPMetric     `json:"post_metrics,omitempty"`
}

// --- Phase 2: Calendar Quality Heatmap ---

type HeatmapCell struct {
	Date         string   `json:"date"`      // YYYY-MM-DD
	Hour         int      `json:"hour"`      // 0..23
	BucketTS     int64    `json:"bucket_ts"` // hour start unix ms
	Level        string   `json:"level"`     // normal, minor, degraded, severe, no_data
	SampleCycles int      `json:"sample_cycles"`
	Availability *float64 `json:"availability"`
	LossRate     *float64 `json:"loss_rate"`
	AvgRTT       *float64 `json:"avg_rtt"`
	P95RTT       *float64 `json:"p95_rtt"`
	AvgJitter    *float64 `json:"avg_jitter"`
	Incidents    int      `json:"incidents"`
}

// --- Phase 2: Multi-Channel Alerting & Offline Queue ---

type AlertChannel struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	ChannelType string            `json:"channel_type"` // telegram, wecom, serverchan, bark, email, webhook
	Enabled     bool              `json:"enabled"`
	Config      map[string]string `json:"config"` // decrypted in memory, masked on API GET for secret keys
	CreatedAt   int64             `json:"created_at"`
	UpdatedAt   int64             `json:"updated_at"`
}

type AlertRule struct {
	ID               int64   `json:"id"`
	RuleKey          string  `json:"rule_key"` // unique key e.g. consecutive_full_loss, loss_5m_high
	Name             string  `json:"name"`
	Description      string  `json:"description"`
	Severity         string  `json:"severity"` // info, warning, critical
	Enabled          bool    `json:"enabled"`
	ThresholdValue   float64 `json:"threshold_value"`
	ThresholdExtra   float64 `json:"threshold_extra"`
	CooldownSec      int     `json:"cooldown_sec"`
	NotifyOnRecovery bool    `json:"notify_on_recovery"`
	SilencedUntil    int64   `json:"silenced_until"`     // unix ms, 0 = not silenced
	MaintWindowStart string  `json:"maint_window_start"` // HH:MM optional
	MaintWindowEnd   string  `json:"maint_window_end"`   // HH:MM optional
	UpdatedAt        int64   `json:"updated_at"`
}

type AlertDelivery struct {
	ID          int64  `json:"id"`
	EventCode   string `json:"event_code"`
	RuleKey     string `json:"rule_key"`
	ChannelID   int64  `json:"channel_id"`
	ChannelName string `json:"channel_name"`
	ChannelType string `json:"channel_type"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	IsRecovery  bool   `json:"is_recovery"`
	IsReplayed  bool   `json:"is_replayed"`
	Status      string `json:"status"` // sent, pending_retry, failed, suppressed
	RetryCount  int    `json:"retry_count"`
	NextRetryAt int64  `json:"next_retry_at"`
	LastError   string `json:"last_error,omitempty"`
	TriggeredAt int64  `json:"triggered_at"`
	DeliveredAt *int64 `json:"delivered_at,omitempty"`
}

type HeartbeatConfig struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`
	IntervalSec int    `json:"interval_sec"`
	LastSentAt  int64  `json:"last_sent_at"`
	LastStatus  string `json:"last_status"`
}
