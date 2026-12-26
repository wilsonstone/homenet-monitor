package model

// Standard target groups required by HomeNet Monitor.
var TargetGroups = []string{
	"家庭局域网",
	"家庭路由器",
	"光猫",
	"运营商接入网",
	"运营商省网",
	"国内电信",
	"国内移动",
	"国内联通",
	"国内公共DNS",
	"国际公共DNS",
	"国内互联网",
	"国际互联网",
	"AI服务",
	"视频业务",
	"游戏业务",
	"自定义目标",
}

type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

type Target struct {
	ID                 int64             `json:"id"`
	Name               string            `json:"name"`
	GroupName          string            `json:"group_name"`
	ProbeType          string            `json:"probe_type"` // icmp, tcp, dns, http
	Address            string            `json:"address"`
	Port               int               `json:"port"`
	IPVersion          string            `json:"ip_version"` // auto, ipv4, ipv6
	IntervalSec        int               `json:"interval_sec"`
	TimeoutMs          int               `json:"timeout_ms"`
	PacketCount        int               `json:"packet_count"`
	PacketIntervalMs   int               `json:"packet_interval_ms"`
	SourceIP           string            `json:"source_ip"`
	InterfaceName      string            `json:"interface_name"`
	DNSProtocol        string            `json:"dns_protocol"`     // udp, tcp, dot, doh
	DNSQueryDomain     string            `json:"dns_query_domain"` // e.g. www.baidu.com
	DNSRecordType      string            `json:"dns_record_type"`  // A, AAAA
	HTTPMethod         string            `json:"http_method"`      // GET, HEAD
	HTTPExpectedStatus int               `json:"http_expected_status"`
	HTTPHeaders        map[string]string `json:"http_headers"`
	HTTPMaxBytes       int               `json:"http_max_bytes"`
	LossWarnPct        float64           `json:"loss_warn_pct"`
	LatencyWarnMs      float64           `json:"latency_warn_ms"`
	Tags               []string          `json:"tags"`
	IsCore             bool              `json:"is_core"`
	Enabled            bool              `json:"enabled"`
	Description        string            `json:"description"`
	CreatedAt          int64             `json:"created_at"`
	UpdatedAt          int64             `json:"updated_at"`

	// Runtime latest snapshot (not persisted on targets table)
	LatestStatus *TargetLatestStatus `json:"latest_status,omitempty"`
}

type TargetLatestStatus struct {
	TS          int64    `json:"ts"`
	Healthy     bool     `json:"healthy"`
	StatusLabel string   `json:"status_label"` // healthy, degraded, down, pending
	LatencyMs   *float64 `json:"latency_ms,omitempty"`
	LossRate    *float64 `json:"loss_rate,omitempty"`
	JitterMs    *float64 `json:"jitter_ms,omitempty"`
	ResolvedIP  string   `json:"resolved_ip,omitempty"`
	IPVersion   string   `json:"ip_version,omitempty"`
	StatusCode  int      `json:"status_code,omitempty"`
	RCode       string   `json:"rcode,omitempty"`
	ErrorMsg    string   `json:"error_msg,omitempty"`
}

type ICMPMetric struct {
	ID              int64     `json:"id"`
	TargetID        int64     `json:"target_id"`
	TS              int64     `json:"ts"` // unix milliseconds
	ResolvedIP      string    `json:"resolved_ip"`
	IPVersion       string    `json:"ip_version"`
	Sent            int       `json:"sent"`
	Received        int       `json:"received"`
	LossRate        float64   `json:"loss_rate"`
	ConsecutiveLoss int       `json:"consecutive_loss"`
	MinRTT          *float64  `json:"min_rtt"`
	MaxRTT          *float64  `json:"max_rtt"`
	AvgRTT          *float64  `json:"avg_rtt"`
	MedianRTT       *float64  `json:"median_rtt"`
	Jitter          *float64  `json:"jitter"`
	StdDev          *float64  `json:"stddev"`
	RTTSamples      []float64 `json:"rtt_samples"`
	LoadTestTag     bool      `json:"load_test_tag"`
	ErrorMsg        string    `json:"error_msg,omitempty"`
}

type TCPMetric struct {
	ID         int64    `json:"id"`
	TargetID   int64    `json:"target_id"`
	TS         int64    `json:"ts"`
	ResolvedIP string   `json:"resolved_ip"`
	IPVersion  string   `json:"ip_version"`
	Success    bool     `json:"success"`
	ConnectMs  *float64 `json:"connect_ms"`
	ErrorType  string   `json:"error_type"` // none, timeout, connection_refused, dns_error, network_unreachable, reset, other
	ErrorMsg   string   `json:"error_msg,omitempty"`
}

type DNSMetric struct {
	ID            int64    `json:"id"`
	TargetID      int64    `json:"target_id"`
	TS            int64    `json:"ts"`
	Server        string   `json:"server"`
	Protocol      string   `json:"protocol"` // udp, tcp, dot, doh
	Domain        string   `json:"domain"`
	RecordType    string   `json:"record_type"` // A, AAAA
	Success       bool     `json:"success"`
	LatencyMs     *float64 `json:"latency_ms"`
	RCode         string   `json:"rcode"`
	Answers       []string `json:"answers"`
	MinTTL        int      `json:"min_ttl"`
	AnswerChanged bool     `json:"answer_changed"`
	ErrorMsg      string   `json:"error_msg,omitempty"`
}

type HTTPMetric struct {
	ID              int64   `json:"id"`
	TargetID        int64   `json:"target_id"`
	TS              int64   `json:"ts"`
	URL             string  `json:"url"`
	ResolvedIP      string  `json:"resolved_ip"`
	Success         bool    `json:"success"`
	StatusCode      int     `json:"status_code"`
	DNSMs           float64 `json:"dns_ms"`
	TCPMs           float64 `json:"tcp_ms"`
	TLSMs           float64 `json:"tls_ms"`
	TTFBMs          float64 `json:"ttfb_ms"`
	DownloadMs      float64 `json:"download_ms"`
	TotalMs         float64 `json:"total_ms"`
	ContentBytes    int64   `json:"content_bytes"`
	TLSCertDaysLeft int     `json:"tls_cert_days_left"`
	ErrorCategory   string  `json:"error_category"` // none, network_error, dns_error, tls_error, http_error, access_restricted, service_error
	ErrorMsg        string  `json:"error_msg,omitempty"`
}

type MetricRollup struct {
	ID           int64    `json:"id"`
	Granularity  string   `json:"granularity"` // 1m, 5m, 1h, 1d
	TargetID     int64    `json:"target_id"`
	ProbeType    string   `json:"probe_type"`
	BucketTS     int64    `json:"bucket_ts"`
	SampleCount  int      `json:"sample_count"`
	SuccessCount int      `json:"success_count"`
	Availability float64  `json:"availability"`
	AvgLoss      float64  `json:"avg_loss"`
	MinRTT       *float64 `json:"min_rtt"`
	MaxRTT       *float64 `json:"max_rtt"`
	AvgRTT       *float64 `json:"avg_rtt"`
	MedianRTT    *float64 `json:"median_rtt"`
	P95RTT       *float64 `json:"p95_rtt"`
	P99RTT       *float64 `json:"p99_rtt"`
	AvgJitter    *float64 `json:"avg_jitter"`
}

type Incident struct {
	ID                   int64    `json:"id"`
	EventCode            string   `json:"event_code"`
	Status               string   `json:"status"`   // open, resolved
	Severity             string   `json:"severity"` // info, warning, critical
	FaultType            string   `json:"fault_type"`
	Scope                string   `json:"scope"`
	LikelyLayer          string   `json:"likely_layer"`
	Confidence           int      `json:"confidence"`
	Title                string   `json:"title"`
	Summary              string   `json:"summary"`
	Evidence             []string `json:"evidence"`
	CounterEvidence      []string `json:"counter_evidence"`
	TroubleshootingSteps []string `json:"troubleshooting_steps"`
	AffectedTargetIDs    []int64  `json:"affected_target_ids"`
	HasForensics         bool     `json:"has_forensics"`
	StartedAt            int64    `json:"started_at"`
	ResolvedAt           *int64   `json:"resolved_at,omitempty"`
	DurationSec          int64    `json:"duration_sec"`
}

type SysMetric struct {
	ID               int64   `json:"id"`
	TS               int64   `json:"ts"`
	CPUPct           float64 `json:"cpu_pct"`
	MemRSSMB         float64 `json:"mem_rss_mb"`
	Goroutines       int     `json:"goroutines"`
	DiskFreeGB       float64 `json:"disk_free_gb"`
	DBSizeMB         float64 `json:"db_size_mb"`
	ProbeQueueDepth  int     `json:"probe_queue_depth"`
	ProbeSuccessRate float64 `json:"probe_success_rate"`
	ScheduleLagMs    float64 `json:"schedule_lag_ms"`
	NICErrors        int64   `json:"nic_errors"`
	UptimeSec        int64   `json:"uptime_sec"`
}

type RetentionPolicy struct {
	RawDays       int `json:"raw_days"`
	Rollup1mDays  int `json:"rollup_1m_days"`
	Rollup5mDays  int `json:"rollup_5m_days"`
	Rollup1hDays  int `json:"rollup_1h_days"`
	Rollup1dDays  int `json:"rollup_1d_days"` // 0 means keep forever
	IncidentsDays int `json:"incidents_days"`
}

func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		RawDays:       7,
		Rollup1mDays:  90,
		Rollup5mDays:  365,
		Rollup1hDays:  1095,
		Rollup1dDays:  0,
		IncidentsDays: 365,
	}
}

type ICMPWindowSummary struct {
	SampleCycles    int      `json:"sample_cycles"`
	SuccessCycles   int      `json:"success_cycles"`
	TotalPackets    int      `json:"total_packets"`
	ReceivedPackets int      `json:"received_packets"`
	Availability    *float64 `json:"availability"`
	LossRate        *float64 `json:"loss_rate"`
	MinRTT          *float64 `json:"min_rtt"`
	MaxRTT          *float64 `json:"max_rtt"`
	AvgRTT          *float64 `json:"avg_rtt"`
	MedianRTT       *float64 `json:"median_rtt"`
	P95RTT          *float64 `json:"p95_rtt"`
	P99RTT          *float64 `json:"p99_rtt"`
	AvgJitter       *float64 `json:"avg_jitter"`
	StdDev          *float64 `json:"stddev"`
	DataSufficient  bool     `json:"data_sufficient"`
}
