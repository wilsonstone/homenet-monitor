package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	ListenAddr       string
	DataDir          string
	DBPath           string
	BackupDir        string
	SecretKey        string
	TZ               string
	LogLevel         string
	MaxConcurrent    int
	BatchFlushSec    int
	BatchSize        int
	DefaultAdminPass string // optional headless bootstrap password
	AllowCORSOrigin  string
	Version          string
}

// Load reads configuration from environment with safe local-first defaults.
func Load() *Config {
	dataDir := getEnv("HOMENET_DATA_DIR", "./data")
	dbPath := getEnv("HOMENET_DB_PATH", filepath.Join(dataDir, "homenet.db"))
	backupDir := getEnv("HOMENET_BACKUP_DIR", filepath.Join(dataDir, "backups"))

	return &Config{
		ListenAddr:       getEnv("HOMENET_LISTEN", "127.0.0.1:8080"),
		DataDir:          dataDir,
		DBPath:           dbPath,
		BackupDir:        backupDir,
		SecretKey:        os.Getenv("HOMENET_SECRET_KEY"),
		TZ:               getEnv("TZ", "Asia/Shanghai"),
		LogLevel:         strings.ToLower(getEnv("HOMENET_LOG_LEVEL", "info")),
		MaxConcurrent:    getEnvInt("HOMENET_MAX_CONCURRENT_PROBES", 40),
		BatchFlushSec:    getEnvInt("HOMENET_BATCH_FLUSH_SEC", 2),
		BatchSize:        getEnvInt("HOMENET_BATCH_SIZE", 200),
		DefaultAdminPass: os.Getenv("HOMENET_ADMIN_PASSWORD"),
		AllowCORSOrigin:  os.Getenv("HOMENET_CORS_ORIGIN"),
		Version:          "0.3.0-phase3",
	}
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}
