package store

import (
	"context"

	"homenet-monitor/internal/model"
)

// MetricSink is an extensible write interface allowing future secondary sinks
// such as VictoriaMetrics or Prometheus Remote Write alongside SQLite.
type MetricSink interface {
	WriteICMPBatch(ctx context.Context, rows []model.ICMPMetric) error
	WriteTCPBatch(ctx context.Context, rows []model.TCPMetric) error
	WriteDNSBatch(ctx context.Context, rows []model.DNSMetric) error
	WriteHTTPBatch(ctx context.Context, rows []model.HTTPMetric) error
}

// Store defines the full Data Access Layer interface for HomeNet Monitor.
type Store interface {
	MetricSink
	Close() error
	DBPath() string
	DBSizeBytes() int64
	BackupTo(ctx context.Context, destPath string) error
	Checkpoint(ctx context.Context) error

	// Users
	CountUsers(ctx context.Context) (int, error)
	CreateUser(ctx context.Context, u *model.User) error
	GetUserByUsername(ctx context.Context, username string) (*model.User, error)
	UpdateUserPassword(ctx context.Context, userID int64, hash string) error

	// Settings
	GetSetting(ctx context.Context, key string) (value string, isSecret bool, found bool, err error)
	SetSetting(ctx context.Context, key, value string, isSecret bool) error
	ListSettings(ctx context.Context) (map[string]struct {
		Value    string
		IsSecret bool
	}, error)

	// Targets
	ListTargets(ctx context.Context) ([]model.Target, error)
	GetTarget(ctx context.Context, id int64) (*model.Target, error)
	CreateTarget(ctx context.Context, t *model.Target) error
	UpdateTarget(ctx context.Context, t *model.Target) error
	DeleteTarget(ctx context.Context, id int64) error
	SetTargetEnabled(ctx context.Context, id int64, enabled bool) error

	// Metric Queries
	QueryICMPMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.ICMPMetric, error)
	QueryICMPMetricsMulti(ctx context.Context, targetIDs []int64, fromMs, toMs int64) ([]model.ICMPMetric, error)
	QueryTCPMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.TCPMetric, error)
	QueryDNSMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.DNSMetric, error)
	QueryHTTPMetrics(ctx context.Context, targetID int64, fromMs, toMs int64, limit int) ([]model.HTTPMetric, error)
	QueryRollups(ctx context.Context, granularity string, targetID int64, fromMs, toMs int64) ([]model.MetricRollup, error)
	UpsertRollups(ctx context.Context, rollups []model.MetricRollup) error

	// Latest snapshots per target
	LatestICMPByTarget(ctx context.Context) (map[int64]model.ICMPMetric, error)
	LatestTCPByTarget(ctx context.Context) (map[int64]model.TCPMetric, error)
	LatestDNSByTarget(ctx context.Context) (map[int64]model.DNSMetric, error)
	LatestHTTPByTarget(ctx context.Context) (map[int64]model.HTTPMetric, error)

	// Incidents
	CreateIncident(ctx context.Context, inc *model.Incident) error
	UpdateIncident(ctx context.Context, inc *model.Incident) error
	GetIncident(ctx context.Context, id int64) (*model.Incident, error)
	ListIncidents(ctx context.Context, status string, fromMs, toMs int64, limit int) ([]model.Incident, error)
	ListOpenIncidents(ctx context.Context) ([]model.Incident, error)
	MaxIncidentID(ctx context.Context) (int64, error)

	// Self-monitoring & Retention
	InsertSysMetric(ctx context.Context, m *model.SysMetric) error
	QuerySysMetrics(ctx context.Context, fromMs, toMs int64, limit int) ([]model.SysMetric, error)
	PruneExpiredData(ctx context.Context, policy model.RetentionPolicy, nowMs int64) (deletedRows int64, err error)

	// Phase 2: Route Traces (MTR / Traceroute)
	InsertRouteTrace(ctx context.Context, tr *model.RouteTrace) error
	GetRouteTrace(ctx context.Context, id int64) (*model.RouteTrace, error)
	ListRouteTraces(ctx context.Context, targetID int64, address string, limit int) ([]model.RouteTrace, error)
	LatestRouteTraceFor(ctx context.Context, targetID int64, address, ipVer, proto string) (*model.RouteTrace, error)

	// Phase 2: Incident Forensics
	UpsertIncidentForensics(ctx context.Context, f *model.IncidentForensics) error
	GetIncidentForensics(ctx context.Context, incidentID int64) (*model.IncidentForensics, error)
	HasIncidentForensics(ctx context.Context, incidentIDs []int64) (map[int64]bool, error)

	// Phase 2: Alert Channels, Rules & Delivery/Offline Queue
	ListAlertChannels(ctx context.Context) ([]model.AlertChannel, error)
	GetAlertChannel(ctx context.Context, id int64) (*model.AlertChannel, error)
	CreateAlertChannel(ctx context.Context, ch *model.AlertChannel) error
	UpdateAlertChannel(ctx context.Context, ch *model.AlertChannel) error
	DeleteAlertChannel(ctx context.Context, id int64) error

	ListAlertRules(ctx context.Context) ([]model.AlertRule, error)
	UpsertAlertRule(ctx context.Context, r *model.AlertRule) error

	InsertAlertDelivery(ctx context.Context, d *model.AlertDelivery) error
	UpdateAlertDelivery(ctx context.Context, d *model.AlertDelivery) error
	ListAlertDeliveries(ctx context.Context, status string, limit int) ([]model.AlertDelivery, error)
	ListPendingRetryDeliveries(ctx context.Context, nowMs int64, limit int) ([]model.AlertDelivery, error)

	// Phase 3: Speedtest & Bufferbloat
	InsertSpeedtestResult(ctx context.Context, r *model.SpeedtestResult) error
	ListSpeedtestResults(ctx context.Context, fromMs, toMs int64, limit int) ([]model.SpeedtestResult, error)
	DailySpeedtestBytes(ctx context.Context, dayStartMs int64) (int64, error)

	// Phase 3: SNMP Devices & Samples
	ListSNMPDevices(ctx context.Context) ([]model.SNMPDevice, error)
	GetSNMPDevice(ctx context.Context, id int64) (*model.SNMPDevice, error)
	CreateSNMPDevice(ctx context.Context, d *model.SNMPDevice) error
	UpdateSNMPDevice(ctx context.Context, d *model.SNMPDevice) error
	UpdateSNMPDeviceStatus(ctx context.Context, id int64, sysDescr, sysName string, polledAt int64, lastErr string) error
	DeleteSNMPDevice(ctx context.Context, id int64) error
	InsertSNMPDeviceSample(ctx context.Context, s *model.SNMPDeviceSample) error
	QuerySNMPDeviceSamples(ctx context.Context, deviceID int64, fromMs, toMs int64, limit int) ([]model.SNMPDeviceSample, error)
	LatestSNMPDeviceSample(ctx context.Context, deviceID int64) (*model.SNMPDeviceSample, error)
	InsertSNMPInterfaceSamples(ctx context.Context, rows []model.SNMPInterfaceSample) error
	QuerySNMPInterfaceSamples(ctx context.Context, deviceID int64, role string, fromMs, toMs int64, limit int) ([]model.SNMPInterfaceSample, error)
	LatestSNMPInterfaces(ctx context.Context, deviceID int64) ([]model.SNMPInterfaceSample, error)
	LatestWANInterfaceSample(ctx context.Context) (*model.SNMPInterfaceSample, error)

	// Phase 3: Public IP & CGNAT History
	InsertPublicIPRecord(ctx context.Context, rec *model.PublicIPRecord) error
	LatestPublicIPRecord(ctx context.Context) (*model.PublicIPRecord, error)
	ListPublicIPHistory(ctx context.Context, limit int) ([]model.PublicIPRecord, error)

	// Phase 3: Quality & ISP Ticket Reports
	InsertQualityReport(ctx context.Context, rep *model.QualityReport) error
	GetQualityReport(ctx context.Context, id int64) (*model.QualityReport, error)
	ListQualityReports(ctx context.Context, reportType string, limit int) ([]model.QualityReport, error)
}
