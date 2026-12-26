package model

// BufferbloatGrades holds configurable RTT delta thresholds (ms) for HomeNet's own grading model.
type BufferbloatGrades struct {
	APlusMaxMs float64 `json:"a_plus_max_ms"` // default 5
	AMaxMs     float64 `json:"a_max_ms"`      // default 15
	BMaxMs     float64 `json:"b_max_ms"`      // default 30
	CMaxMs     float64 `json:"c_max_ms"`      // default 60
	DMaxMs     float64 `json:"d_max_ms"`      // default 150
}

func DefaultBufferbloatGrades() BufferbloatGrades {
	return BufferbloatGrades{
		APlusMaxMs: 5,
		AMaxMs:     15,
		BMaxMs:     30,
		CMaxMs:     60,
		DMaxMs:     150,
	}
}

// SpeedtestConfig controls manual/scheduled bandwidth & bufferbloat testing.
// AutoEnabled defaults to false per project specification.
type SpeedtestConfig struct {
	ContractDownMbps   float64           `json:"contract_down_mbps"`
	ContractUpMbps     float64           `json:"contract_up_mbps"`
	Provider           string            `json:"provider"`             // http, speedtest_cli, iperf3
	DownloadURL        string            `json:"download_url"`         // custom HTTP download URL
	UploadURL          string            `json:"upload_url"`           // optional custom HTTP upload URL
	IperfHost          string            `json:"iperf_host"`           // host[:port] for iperf3
	IperfPort          int               `json:"iperf_port"`           // default 5201
	SpeedtestServerID  string            `json:"speedtest_server_id"`  // optional Speedtest CLI server id
	Concurrency        int               `json:"concurrency"`          // 1..16, default 4
	DurationSec        int               `json:"duration_sec"`         // 3..20, default 8
	AutoEnabled        bool              `json:"auto_enabled"`         // default false!
	ScheduleTimes      []string          `json:"schedule_times"`       // e.g. ["08:00","21:00"]
	DailyBudgetMB      int64             `json:"daily_budget_mb"`      // max bytes/day in MB, default 2048
	HighLoadDeferPct   float64           `json:"high_load_defer_pct"`  // defer if WAN util > pct, default 40
	ProbeTargetAddress string            `json:"probe_target_address"` // RTT probe target during bufferbloat
	BufferbloatGrades  BufferbloatGrades `json:"bufferbloat_grades"`
}

func DefaultSpeedtestConfig() SpeedtestConfig {
	return SpeedtestConfig{
		ContractDownMbps:   300,
		ContractUpMbps:     30,
		Provider:           "http",
		DownloadURL:        "https://speed.cloudflare.com/__down?bytes=25000000",
		UploadURL:          "https://speed.cloudflare.com/__up",
		IperfPort:          5201,
		Concurrency:        4,
		DurationSec:        8,
		AutoEnabled:        false,
		ScheduleTimes:      []string{"08:30", "21:00"},
		DailyBudgetMB:      2048,
		HighLoadDeferPct:   40,
		ProbeTargetAddress: "223.5.5.5",
		BufferbloatGrades:  DefaultBufferbloatGrades(),
	}
}

type SpeedtestResult struct {
	ID                int64    `json:"id"`
	TS                int64    `json:"ts"`
	TriggerType       string   `json:"trigger_type"` // manual, scheduled, bufferbloat
	Provider          string   `json:"provider"`     // http, speedtest_cli, iperf3
	ServerName        string   `json:"server_name"`
	DownloadMbps      float64  `json:"download_mbps"`
	UploadMbps        float64  `json:"upload_mbps"`
	IdleRTTMs         *float64 `json:"idle_rtt_ms"`
	DownLoadedRTTMs   *float64 `json:"down_loaded_rtt_ms"`
	UpLoadedRTTMs     *float64 `json:"up_loaded_rtt_ms"`
	BidiLoadedRTTMs   *float64 `json:"bidi_loaded_rtt_ms"`
	DownDeltaMs       *float64 `json:"down_delta_ms"`
	UpDeltaMs         *float64 `json:"up_delta_ms"`
	BidiDeltaMs       *float64 `json:"bidi_delta_ms"`
	JitterMs          *float64 `json:"jitter_ms"`
	LossPct           float64  `json:"loss_pct"`
	DownCompliancePct *float64 `json:"down_compliance_pct"`
	UpCompliancePct   *float64 `json:"up_compliance_pct"`
	BytesUsed         int64    `json:"bytes_used"`
	PeriodTag         string   `json:"period_tag"` // morning_peak, daytime, evening_peak, night
	IsBufferbloat     bool     `json:"is_bufferbloat"`
	BufferbloatGrade  string   `json:"bufferbloat_grade"` // A+, A, B, C, D, F, ""
	GradeStandardNote string   `json:"grade_standard_note"`
	SQMRecommendation string   `json:"sqm_recommendation"`
	DeferredReason    string   `json:"deferred_reason,omitempty"`
	ErrorMsg          string   `json:"error_msg,omitempty"`
}

// SNMPDevice represents a read-only SNMP v2c/v3 monitored network device (router, switch, OpenWrt/iStoreOS).
type SNMPDevice struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	DeviceType    string `json:"device_type"` // router, openwrt, istoreos, switch, generic
	Version       string `json:"version"`     // v2c, v3
	Community     string `json:"community"`   // encrypted in DB, masked in API
	V3Username    string `json:"v3_username"`
	V3Security    string `json:"v3_security"`   // noAuthNoPriv, authNoPriv, authPriv
	V3AuthProto   string `json:"v3_auth_proto"` // SHA, SHA256, MD5
	V3AuthPass    string `json:"v3_auth_pass"`  // encrypted in DB, masked in API
	V3PrivProto   string `json:"v3_priv_proto"` // AES, AES256, DES
	V3PrivPass    string `json:"v3_priv_pass"`  // encrypted in DB, masked in API
	PollIntervalS int    `json:"poll_interval_sec"`
	WANInterface  string `json:"wan_interface"` // optional explicit WAN interface name, e.g. pppoe-wan / eth0
	Enabled       bool   `json:"enabled"`
	SysDescr      string `json:"sys_descr"`
	SysName       string `json:"sys_name"`
	LastPolledAt  int64  `json:"last_polled_at"`
	LastError     string `json:"last_error"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

type SNMPDeviceSample struct {
	ID        int64    `json:"id"`
	DeviceID  int64    `json:"device_id"`
	TS        int64    `json:"ts"`
	CPUPct    *float64 `json:"cpu_pct"`
	MemPct    *float64 `json:"mem_pct"`
	UptimeSec int64    `json:"uptime_sec"`
	WANIP     string   `json:"wan_ip"`
}

type SNMPInterfaceSample struct {
	ID           int64   `json:"id"`
	DeviceID     int64   `json:"device_id"`
	TS           int64   `json:"ts"`
	IfIndex      int     `json:"if_index"`
	IfName       string  `json:"if_name"`
	Role         string  `json:"role"`        // wan, lan, other
	OperStatus   string  `json:"oper_status"` // up, down, unknown
	SpeedMbps    uint64  `json:"speed_mbps"`
	InOctets     uint64  `json:"in_octets"`
	OutOctets    uint64  `json:"out_octets"`
	Is64Bit      bool    `json:"is_64bit"`
	RxMbps       float64 `json:"rx_mbps"`
	TxMbps       float64 `json:"tx_mbps"`
	InErrors     uint64  `json:"in_errors"`
	OutErrors    uint64  `json:"out_errors"`
	InDiscards   uint64  `json:"in_discards"`
	OutDiscards  uint64  `json:"out_discards"`
	CounterEvent string  `json:"counter_event,omitempty"` // reboot_reset, wrap_handled, speed_changed, index_changed
}

// PublicIPConfig configures optional external IP discovery services.
type PublicIPConfig struct {
	Enabled       bool     `json:"enabled"`
	IntervalMin   int      `json:"interval_min"` // default 15
	IPv4Endpoints []string `json:"ipv4_endpoints"`
	IPv6Endpoints []string `json:"ipv6_endpoints"`
	ManualWANIP   string   `json:"manual_wan_ip"` // optional user-entered router WAN IP for CGNAT comparison if no SNMP
}

func DefaultPublicIPConfig() PublicIPConfig {
	return PublicIPConfig{
		Enabled:     true,
		IntervalMin: 15,
		IPv4Endpoints: []string{
			"https://4.ipw.cn",
			"https://api4.ipify.org",
		},
		IPv6Endpoints: []string{
			"https://6.ipw.cn",
			"https://api6.ipify.org",
		},
	}
}

type PublicIPRecord struct {
	ID           int64  `json:"id"`
	TS           int64  `json:"ts"`
	IPv4         string `json:"ipv4"`
	IPv6         string `json:"ipv6"`
	ASN          string `json:"asn"`
	ISP          string `json:"isp"`
	Geo          string `json:"geo"`
	RouterWANIP  string `json:"router_wan_ip"`
	CGNATStatus  string `json:"cgnat_status"` // public_direct, suspected_cgnat, double_nat_or_cgnat, unconfirmed
	CGNATReason  string `json:"cgnat_reason"`
	IPv4Changed  bool   `json:"ipv4_changed"`
	IPv6Changed  bool   `json:"ipv6_changed"`
	QuerySources string `json:"query_sources"`
}

// QualityReport represents a persisted periodic (daily/weekly/monthly) or ISP ticket report.
type QualityReport struct {
	ID          int64          `json:"id"`
	ReportCode  string         `json:"report_code"`
	ReportType  string         `json:"report_type"` // daily, weekly, monthly, isp_ticket
	Title       string         `json:"title"`
	FromMs      int64          `json:"from_ms"`
	ToMs        int64          `json:"to_ms"`
	GeneratedAt int64          `json:"generated_at"`
	Data        map[string]any `json:"data"`
}
