package api

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"homenet-monitor/internal/auth"
	"homenet-monitor/internal/bootstrap"
	"homenet-monitor/internal/config"
	"homenet-monitor/internal/crypto"
	"homenet-monitor/internal/events"
	"homenet-monitor/internal/forensics"
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/notify"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/publicip"
	"homenet-monitor/internal/reports"
	"homenet-monitor/internal/retention"
	"homenet-monitor/internal/scheduler"
	"homenet-monitor/internal/snmp"
	"homenet-monitor/internal/speedtest"
	"homenet-monitor/internal/store"
	"homenet-monitor/internal/sysmon"
)

type Server struct {
	cfg          *config.Config
	st           store.Store
	authMgr      *auth.Manager
	box          *crypto.Box
	sched        *scheduler.Scheduler
	engine       *events.Engine
	retMgr       *retention.Manager
	sysMon       *sysmon.Monitor
	forensicsCol *forensics.Collector
	notifier     *notify.Manager
	speedMgr     *speedtest.Manager
	snmpCol      *snmp.Collector
	pubIPMon     *publicip.Monitor
	repGen       *reports.Generator
	sse          *SSEHub
	staticFS     fs.FS
	loginRL      *loginRateLimiter
	mtrSem       chan struct{}
	setupMu      sync.Mutex
}

type Dependencies struct {
	Config    *config.Config
	Store     store.Store
	Auth      *auth.Manager
	Box       *crypto.Box
	Sched     *scheduler.Scheduler
	Engine    *events.Engine
	RetMgr    *retention.Manager
	SysMon    *sysmon.Monitor
	Forensics *forensics.Collector
	Notifier  *notify.Manager
	Speedtest *speedtest.Manager
	SNMP      *snmp.Collector
	PublicIP  *publicip.Monitor
	Reports   *reports.Generator
	SSE       *SSEHub
	StaticFS  fs.FS
}

func NewServer(d Dependencies) *Server {
	return &Server{
		cfg:          d.Config,
		st:           d.Store,
		authMgr:      d.Auth,
		box:          d.Box,
		sched:        d.Sched,
		engine:       d.Engine,
		retMgr:       d.RetMgr,
		sysMon:       d.SysMon,
		forensicsCol: d.Forensics,
		notifier:     d.Notifier,
		speedMgr:     d.Speedtest,
		snmpCol:      d.SNMP,
		pubIPMon:     d.PublicIP,
		repGen:       d.Reports,
		sse:          d.SSE,
		staticFS:     d.StaticFS,
		loginRL:      newLoginRateLimiter(12, 5*time.Minute),
		mtrSem:       make(chan struct{}, 3),
	}
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)

	r.Route("/api/v1", func(api chi.Router) {
		// Public endpoints
		api.Get("/health", s.handleHealth)
		api.Get("/auth/status", s.handleAuthStatus)
		api.Post("/auth/setup", s.handleAuthSetup)
		api.Post("/auth/login", s.handleAuthLogin)
		api.Post("/auth/logout", s.handleAuthLogout)
		api.Get("/public/overview", s.handlePublicOverview)

		// Protected endpoints
		api.Group(func(priv chi.Router) {
			priv.Use(s.requireAuth)

			priv.Post("/auth/password", s.handleChangePassword)

			priv.Get("/overview", s.handleOverview)
			priv.Get("/stream", s.sse.ServeHTTP)

			// Targets
			priv.Get("/targets", s.handleListTargets)
			priv.Post("/targets", s.handleCreateTarget)
			priv.Put("/targets/{id}", s.handleUpdateTarget)
			priv.Delete("/targets/{id}", s.handleDeleteTarget)
			priv.Post("/targets/{id}/toggle", s.handleToggleTarget)
			priv.Post("/targets/test", s.handleTestTarget)
			priv.Get("/targets/templates", s.handleGetTemplates)
			priv.Post("/targets/templates/apply", s.handleApplyTemplates)
			priv.Post("/targets/verify-reachability", s.handleVerifyReachability)
			priv.Get("/targets/export.csv", s.handleExportTargetsCSV)
			priv.Post("/targets/import.csv", s.handleImportTargetsCSV)

			// Metrics & Reports
			priv.Get("/metrics/icmp", s.handleICMPMetrics)
			priv.Get("/metrics/tcp", s.handleTCPMetrics)
			priv.Get("/metrics/dns", s.handleDNSMetrics)
			priv.Get("/metrics/http", s.handleHTTPMetrics)
			priv.Get("/metrics/heatmap", s.handleHeatmap)
			priv.Get("/reports/export", s.handleExportReport)

			// Phase 2: Routing / MTR & Path Diff
			priv.Post("/routing/trace", s.handleRunTrace)
			priv.Get("/routing/traces", s.handleListTraces)
			priv.Get("/routing/traces/{id}", s.handleGetTrace)
			priv.Get("/routing/diff", s.handleDiffTraces)

			// Incidents & Forensics
			priv.Get("/incidents", s.handleListIncidents)
			priv.Get("/incidents/{id}", s.handleGetIncident)
			priv.Post("/incidents/{id}/resolve", s.handleResolveIncident)
			priv.Get("/incidents/{id}/forensics", s.handleGetForensics)
			priv.Post("/incidents/{id}/forensics/capture", s.handleCaptureForensics)
			priv.Get("/incidents/{id}/export", s.handleExportForensics)

			// Phase 2: Multi-Channel Alerts, Rules & Offline Queue
			priv.Get("/alerts/channels", s.handleListAlertChannels)
			priv.Post("/alerts/channels", s.handleSaveAlertChannel)
			priv.Put("/alerts/channels/{id}", s.handleSaveAlertChannel)
			priv.Delete("/alerts/channels/{id}", s.handleDeleteAlertChannel)
			priv.Post("/alerts/channels/{id}/test", s.handleTestAlertChannel)
			priv.Get("/alerts/rules", s.handleListAlertRules)
			priv.Put("/alerts/rules/{key}", s.handleUpdateAlertRule)
			priv.Get("/alerts/deliveries", s.handleListAlertDeliveries)
			priv.Post("/alerts/replay", s.handleReplayAlerts)
			priv.Get("/alerts/heartbeat", s.handleGetHeartbeat)
			priv.Put("/alerts/heartbeat", s.handleSaveHeartbeat)

			// Phase 3: Speedtest & Bufferbloat
			priv.Get("/speedtest/config", s.handleGetSpeedtestConfig)
			priv.Put("/speedtest/config", s.handleSaveSpeedtestConfig)
			priv.Post("/speedtest/run", s.handleRunSpeedtest)
			priv.Get("/speedtest/results", s.handleListSpeedtestResults)

			// Phase 3: SNMP Devices & Interfaces
			priv.Get("/snmp/devices", s.handleListSNMPDevices)
			priv.Post("/snmp/devices", s.handleSaveSNMPDevice)
			priv.Put("/snmp/devices/{id}", s.handleSaveSNMPDevice)
			priv.Delete("/snmp/devices/{id}", s.handleDeleteSNMPDevice)
			priv.Post("/snmp/devices/{id}/test", s.handleTestSNMPDevice)
			priv.Get("/snmp/metrics", s.handleSNMPMetrics)

			// Phase 3: Public IP & CGNAT
			priv.Get("/publicip/status", s.handleGetPublicIPStatus)
			priv.Put("/publicip/config", s.handleSavePublicIPConfig)
			priv.Post("/publicip/check", s.handleCheckPublicIP)

			// Phase 3: Periodic Quality Reports & ISP Ticket Mode
			priv.Get("/reports", s.handleListQualityReports)
			priv.Post("/reports/generate", s.handleGenerateQualityReport)
			priv.Get("/reports/{id}", s.handleGetQualityReport)
			priv.Get("/reports/{id}/export", s.handleExportQualityReport)

			// System & Self-Monitoring
			priv.Get("/system/info", s.handleSystemInfo)
			priv.Get("/system/selfmon", s.handleSelfMon)
			priv.Get("/system/settings", s.handleGetSettings)
			priv.Put("/system/settings", s.handleUpdateSettings)
			priv.Post("/system/retention/run", s.handleRunRetention)
			priv.Post("/system/backup", s.handleCreateBackup)
			priv.Get("/system/backups", s.handleListBackups)
		})
	})

	// Serve embedded Vue 3 SPA
	if s.staticFS != nil {
		r.NotFound(s.serveSPA)
	}
	return r
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if s.cfg.AllowCORSOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", s.cfg.AllowCORSOrigin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) verifyActiveClaims(r *http.Request) (*auth.Claims, bool) {
	claims, err := s.authMgr.ExtractFromRequest(r)
	if err != nil || claims == nil {
		return nil, false
	}
	u, err := s.st.GetUserByUsername(r.Context(), claims.Username)
	if err != nil || u == nil || (claims.PwdVer != 0 && u.UpdatedAt != claims.PwdVer) {
		return nil, false
	}
	return claims, true
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.verifyActiveClaims(r); !ok {
			s.authMgr.ClearSessionCookie(w)
			writeErr(w, http.StatusUnauthorized, "登录凭证已失效，请重新登录")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeErr(w, http.StatusNotFound, "API 端点不存在")
		return
	}
	cleanPath := strings.TrimPrefix(filepath.Clean(r.URL.Path), "/")
	if cleanPath == "" || cleanPath == "." {
		cleanPath = "index.html"
	}
	f, err := s.staticFS.Open(cleanPath)
	if err != nil {
		data, err2 := fs.ReadFile(s.staticFS, "index.html")
		if err2 != nil {
			http.Error(w, "前端资源未构建，请先运行 cd web && npm run build", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		_, _ = w.Write(data)
		return
	}
	_ = f.Close()
	if strings.HasPrefix(cleanPath, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.FileServer(http.FS(s.staticFS)).ServeHTTP(w, r)
}

// --- Auth & Health Handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"version":    s.cfg.Version,
		"uptime_sec": s.sysMon.UptimeSec(),
		"ts":         time.Now().UnixMilli(),
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	cnt, err := s.st.CountUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	initialized := cnt > 0
	claims, authed := s.verifyActiveClaims(r)
	if !authed {
		// Clear stale/revoked session cookie so client never enters a /login <-> /overview redirect loop
		if _, err := r.Cookie(auth.SessionCookieName); err == nil {
			s.authMgr.ClearSessionCookie(w)
		}
	}
	username := ""
	if authed && claims != nil {
		username = claims.Username
	}
	var gw, iface string
	if !initialized || authed {
		gw, iface = bootstrap.DetectDefaultGateway()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":        initialized,
		"authenticated":      authed,
		"username":           username,
		"version":            s.cfg.Version,
		"detected_gateway":   gw,
		"detected_interface": iface,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	cnt, err := s.st.CountUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cnt > 0 {
		writeErr(w, http.StatusConflict, "系统已完成初始化，请直接登录")
		return
	}
	var body struct {
		Username          string `json:"username"`
		Password          string `json:"password"`
		ApplyDefaultProbe bool   `json:"apply_default_targets"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(body.Username) == "" {
		body.Username = "admin"
	}
	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u := &model.User{Username: strings.TrimSpace(body.Username), PasswordHash: hash, Role: "admin"}
	if err := s.st.CreateUser(r.Context(), u); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	createdTargets := 0
	if body.ApplyDefaultProbe {
		for _, t := range bootstrap.DefaultTemplates() {
			if probe.NormalizeAndValidateTarget(&t) == nil {
				if s.st.CreateTarget(r.Context(), &t) == nil {
					createdTargets++
				}
			}
		}
		_ = s.sched.Reload(r.Context())
	}

	tok, exp, err := s.authMgr.IssueToken(u.ID, u.Username, u.Role, u.UpdatedAt)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.authMgr.SetSessionCookie(w, tok, exp)
	writeJSON(w, http.StatusCreated, map[string]any{
		"username":        u.Username,
		"token":           tok,
		"created_targets": createdTargets,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.loginRL.Allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "登录尝试过于频繁，请 5 分钟后再试")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(body.Username) == "" {
		body.Username = "admin"
	}
	u, err := s.st.GetUserByUsername(r.Context(), strings.TrimSpace(body.Username))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u == nil || !auth.VerifyPassword(u.PasswordHash, body.Password) {
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	s.loginRL.Reset(ip)
	tok, exp, err := s.authMgr.IssueToken(u.ID, u.Username, u.Role, u.UpdatedAt)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.authMgr.SetSessionCookie(w, tok, exp)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": u.Username,
		"role":     u.Role,
		"token":    tok,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	s.authMgr.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.authMgr.ExtractFromRequest(r)
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	u, err := s.st.GetUserByUsername(r.Context(), claims.Username)
	if err != nil || u == nil {
		writeErr(w, http.StatusUnauthorized, "用户不存在")
		return
	}
	if !auth.VerifyPassword(u.PasswordHash, body.OldPassword) {
		writeErr(w, http.StatusBadRequest, "原密码不正确")
		return
	}
	hash, err := auth.HashPassword(body.NewPassword)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.st.UpdateUserPassword(r.Context(), u.ID, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Re-issue fresh session cookie for current browser while revoking all older sessions
	if updatedUser, err := s.st.GetUserByUsername(r.Context(), u.Username); err == nil && updatedUser != nil {
		if tok, exp, err := s.authMgr.IssueToken(updatedUser.ID, updatedUser.Username, updatedUser.Role, updatedUser.UpdatedAt); err == nil {
			s.authMgr.SetSessionCookie(w, tok, exp)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

// --- Incidents ---

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	list, err := s.st.ListIncidents(r.Context(), status, 0, 0, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": list})
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效事件 ID")
		return
	}
	inc, err := s.st.GetIncident(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if inc == nil {
		writeErr(w, http.StatusNotFound, "事件不存在")
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleResolveIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效事件 ID")
		return
	}
	inc, err := s.engine.ManualResolve(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if inc == nil {
		writeErr(w, http.StatusNotFound, "事件不存在")
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

// --- System & Self-Monitoring ---

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	gw, iface := bootstrap.DetectDefaultGateway()
	writeJSON(w, http.StatusOK, map[string]any{
		"version":            s.cfg.Version,
		"os":                 runtime.GOOS,
		"arch":               runtime.GOARCH,
		"go_version":         runtime.Version(),
		"num_cpu":            runtime.NumCPU(),
		"timezone":           s.cfg.TZ,
		"listen_addr":        s.cfg.ListenAddr,
		"detected_gateway":   gw,
		"detected_interface": iface,
		"interfaces":         bootstrap.ListInterfaces(),
		"capabilities": map[string]any{
			"phase1_mvp":          true,
			"phase2_complete":     true,
			"phase3_complete":     true,
			"icmp_smokeping":      true,
			"tcp_probe":           true,
			"dns_udp_tcp_dot_doh": true,
			"http_waterfall":      true,
			"ipv4_ipv6":           true,
			"mtr_traceroute":      true,
			"forensics_bundle":    true,
			"heatmap_calendar":    true,
			"external_alerts":     true,
			"rules_12_scenarios":  true,
			"speedtest":           true,
			"bufferbloat":         true,
			"snmp_devices":        true,
			"public_ip_cgnat":     true,
			"quality_reports":     true,
			"ai_and_mcp":          "phase4",
		},
	})
}

func (s *Server) handleSelfMon(w http.ResponseWriter, r *http.Request) {
	fromMs, toMs, rng := parseTimeRange(r)
	history, _ := s.st.QuerySysMetrics(r.Context(), fromMs, toMs, 500)
	writeJSON(w, http.StatusOK, map[string]any{
		"range":   rng,
		"current": s.sysMon.Latest(),
		"history": history,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	all, _ := s.st.ListSettings(r.Context())
	safeMap := make(map[string]string, len(all))
	for k, v := range all {
		if v.IsSecret {
			safeMap[k] = "******"
		} else {
			safeMap[k] = v.Value
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"retention":      s.retMgr.GetPolicy(),
		"listen_addr":    s.cfg.ListenAddr,
		"max_concurrent": s.cfg.MaxConcurrent,
		"timezone":       s.cfg.TZ,
		"extra":          safeMap,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Retention *model.RetentionPolicy `json:"retention"`
		Secrets   map[string]string      `json:"secrets"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if body.Retention != nil {
		if err := s.retMgr.SetPolicy(r.Context(), *body.Retention); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	for k, v := range body.Secrets {
		if k == "" || v == "" || v == "******" {
			continue
		}
		enc, err := s.box.Encrypt(v)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "敏感配置加密失败")
			return
		}
		if err := s.st.SetSetting(r.Context(), k, enc, true); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"updated":   true,
		"retention": s.retMgr.GetPolicy(),
	})
}

func (s *Server) handleRunRetention(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.retMgr.RunMaintenance(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted_rows": deleted,
		"db_size_mb":   float64(s.st.DBSizeBytes()) / (1024 * 1024),
	})
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	name := fmt.Sprintf("homenet-backup-%s.db", time.Now().Format("20060102-150405"))
	dest := filepath.Join(s.cfg.BackupDir, name)
	if err := s.st.BackupTo(r.Context(), dest); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	st, _ := os.Stat(dest)
	var size int64
	if st != nil {
		size = st.Size()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"filename":   name,
		"size_bytes": size,
		"created_at": time.Now().UnixMilli(),
	})
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(s.cfg.BackupDir)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"backups": []any{}})
		return
	}
	type bItem struct {
		Filename  string `json:"filename"`
		SizeBytes int64  `json:"size_bytes"`
		ModTime   int64  `json:"mod_time"`
	}
	out := make([]bItem, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		if info, err := e.Info(); err == nil {
			out = append(out, bItem{
				Filename:  e.Name(),
				SizeBytes: info.Size(),
				ModTime:   info.ModTime().UnixMilli(),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": out})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
