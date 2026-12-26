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
}
