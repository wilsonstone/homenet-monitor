package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"homenet-monitor/internal/api"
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
	"homenet-monitor/internal/store/sqlite"
	"homenet-monitor/internal/sysmon"
	"homenet-monitor/web"
)

func main() {
	cfg := config.Load()

	if loc, err := time.LoadLocation(cfg.TZ); err == nil {
		time.Local = loc
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseLogLevel(cfg.LogLevel),
	}))
	slog.SetDefault(logger)

	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		slog.Error("failed to create data dir", "dir", cfg.DataDir, "err", err)
		os.Exit(1)
	}

	box, err := crypto.NewBox(cfg.SecretKey, cfg.DataDir)
	if err != nil {
		slog.Error("failed to initialize encryption box", "err", err)
		os.Exit(1)
	}

	st, err := sqlite.Open(cfg.DBPath)
	if err != nil {
		slog.Error("failed to open sqlite database", "path", cfg.DBPath, "err", err)
		os.Exit(1)
	}
	defer st.Close()

	// Optional headless admin bootstrap via env HOMENET_ADMIN_PASSWORD
	if cfg.DefaultAdminPass != "" {
		if cnt, err := st.CountUsers(context.Background()); err == nil && cnt == 0 {
			if hash, err := auth.HashPassword(cfg.DefaultAdminPass); err == nil {
				_ = st.CreateUser(context.Background(), &model.User{
					Username:     "admin",
					PasswordHash: hash,
					Role:         "admin",
				})
				slog.Info("bootstrapped admin account from environment variable")
				if existing, _ := st.ListTargets(context.Background()); len(existing) == 0 {
					for _, t := range bootstrap.DefaultTemplates() {
						if probe.NormalizeAndValidateTarget(&t) == nil {
							_ = st.CreateTarget(context.Background(), &t)
						}
					}
					slog.Info("seeded default monitoring targets")
				}
			}
		}
	}

	sseHub := api.NewSSEHub()
	authMgr := auth.NewManager(box.KeyBytes(), 7*24*time.Hour)
	batcher := store.NewBatchWriter(cfg.BatchFlushSec, cfg.BatchSize, st)
	defer batcher.Close()

	notifier := notify.NewManager(st, box, func(d model.AlertDelivery) {
		sseHub.Broadcast("alert_delivery", d)
	})
	notifier.Start()
	defer notifier.Stop()

	var forensicsCol *forensics.Collector

	incEngine := events.NewEngine(st, func(eventType string, inc model.Incident) {
		sseHub.Broadcast(eventType, inc)
		// Phase 2: Auto-capture forensic bundle on incident open, refresh post-recovery on resolve
		if forensicsCol != nil {
			if eventType == "incident_opened" {
				forensicsCol.CaptureAsync(inc)
			} else if eventType == "incident_resolved" {
				go func(resolved model.Incident) {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					forensicsCol.RefreshPostRecovery(ctx, resolved)
				}(inc)
			}
		}
		// Phase 2: Dispatch multi-channel alerts (with offline retry queue)
		go func(et string, i model.Incident) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			notifier.NotifyIncident(ctx, et, i)
		}(eventType, inc)
	})

	sched := scheduler.New(st, batcher, incEngine, cfg.MaxConcurrent, func(ev scheduler.LiveEvent) {
		sseHub.Broadcast(ev.Type, ev)
	})
	if err := sched.Start(); err != nil {
		slog.Error("failed to start scheduler", "err", err)
		os.Exit(1)
	}
	defer sched.Stop()

	retMgr := retention.NewManager(st)
	retMgr.Start()
	defer retMgr.Stop()

	sysMon := sysmon.NewMonitor(st, cfg.DataDir, sched)
	sysMon.Start()
	defer sysMon.Stop()

	incEngine.SetSysHealthProvider(sysMon)
	forensicsCol = forensics.NewCollector(st, sysMon)

	// Phase 3: Speedtest/Bufferbloat, SNMP Devices, Public IP/CGNAT, Periodic Quality Reports
	speedMgr := speedtest.NewManager(st, notifier, func(res model.SpeedtestResult) {
		sseHub.Broadcast("speedtest_result", res)
	})
	sched.SetLoadTestChecker(speedMgr.IsLoadTestActive)
	speedMgr.Start()
	defer speedMgr.Stop()

	snmpCol := snmp.NewCollector(st, box, notifier, func(devID int64, devS model.SNMPDeviceSample, ifaces []model.SNMPInterfaceSample) {
		sseHub.Broadcast("snmp_sample", map[string]any{"device_id": devID, "sample": devS, "interfaces": ifaces})
	})
	snmpCol.Start()
	defer snmpCol.Stop()
	speedMgr.SetWANLoadProvider(snmpCol)

	pubIPMon := publicip.NewMonitor(st, notifier, func(rec model.PublicIPRecord) {
		sseHub.Broadcast("public_ip", rec)
	})
	pubIPMon.SetWANIPProvider(snmpCol)
	pubIPMon.Start()
	defer pubIPMon.Stop()

	repGen := reports.NewGenerator(st)

	// Background Phase 2 & 3 periodic jobs: scheduled core MTR + Rule 7 check + automatic daily/weekly/monthly reports
	p2Ctx, p2Cancel := context.WithCancel(context.Background())
	defer p2Cancel()
	go runPhase2PeriodicJobs(p2Ctx, st, incEngine, notifier, sseHub, repGen)

	staticFS, _ := web.DistFS()
	srv := api.NewServer(api.Dependencies{
		Config:    cfg,
		Store:     st,
		Auth:      authMgr,
		Box:       box,
		Sched:     sched,
		Engine:    incEngine,
		RetMgr:    retMgr,
		SysMon:    sysMon,
		Forensics: forensicsCol,
		Notifier:  notifier,
		Speedtest: speedMgr,
		SNMP:      snmpCol,
		PublicIP:  pubIPMon,
		Reports:   repGen,
		SSE:       sseHub,
		StaticFS:  staticFS,
	})

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	go func() {
		slog.Info("HomeNet Monitor started",
			"version", cfg.Version,
			"listen", cfg.ListenAddr,
			"db", cfg.DBPath,
			"tz", cfg.TZ,
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("http server error", "err", err)
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	slog.Info("shutting down gracefully", "signal", sig.String())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p2Cancel()
	sseHub.Close()
	_ = httpSrv.Shutdown(ctx)
	sched.Stop()
	batcher.Flush(ctx)
	slog.Info("shutdown complete")
}

func runPhase2PeriodicJobs(ctx context.Context, st store.Store, eng *events.Engine, notifier *notify.Manager, sse *api.SSEHub, repGen *reports.Generator) {
	mtrTicker := time.NewTicker(30 * time.Minute)
	ruleTicker := time.NewTicker(15 * time.Minute)
	reportTicker := time.NewTicker(10 * time.Minute)
	defer mtrTicker.Stop()
	defer ruleTicker.Stop()
	defer reportTicker.Stop()

	lastDailyDay := ""
	lastWeeklyKey := ""
	lastMonthlyKey := ""

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-reportTicker.C:
			if repGen == nil {
				continue
			}
			// Auto-generate daily report at 00:05+, weekly on Monday 00:10+, monthly on 1st 00:15+
			if now.Hour() == 0 && now.Minute() >= 5 {
				dayKey := now.Format("2006-01-02")
				if dayKey != lastDailyDay {
					lastDailyDay = dayKey
					rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					_, _ = repGen.Generate(rCtx, "daily", 0, 0, true)
					cancel()
				}
				if now.Weekday() == time.Monday {
					_, wk := now.ISOWeek()
					wkKey := now.Format("2006") + "-" + string(rune('0'+wk/10)) + string(rune('0'+wk%10))
					if wkKey != lastWeeklyKey {
						lastWeeklyKey = wkKey
						rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
						_, _ = repGen.Generate(rCtx, "weekly", 0, 0, true)
						cancel()
					}
				}
				if now.Day() == 1 {
					mKey := now.Format("2006-01")
					if mKey != lastMonthlyKey {
						lastMonthlyKey = mKey
						rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
						_, _ = repGen.Generate(rCtx, "monthly", 0, 0, true)
						cancel()
					}
				}
			}
		case <-ruleTicker.C:
			rCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			eng.EvaluatePeriodicRules(rCtx)
			cancel()
		case <-mtrTicker.C:
			mCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
			targets, err := st.ListTargets(mCtx)
			if err == nil {
				ran := 0
				for _, t := range targets {
					if !t.Enabled || !t.IsCore || t.ProbeType != "icmp" || t.GroupName == "家庭路由器" || t.GroupName == "家庭局域网" {
						continue
					}
					prev, _ := st.LatestRouteTraceFor(mCtx, t.ID, t.Address, t.IPVersion, "icmp")
					tr := probe.RunMTR(mCtx, probe.MTRConfig{
						TargetID: t.ID, TargetName: t.Name, Address: t.Address,
						IPVersion: t.IPVersion, Protocol: "icmp", MaxHops: 24, Rounds: 4, TimeoutMs: 1200,
						TriggerType: "scheduled",
					}, prev)
					if st.InsertRouteTrace(mCtx, &tr) == nil {
						eng.ObserveRouteTrace(mCtx, tr, prev)
						sse.Broadcast("route_trace", tr)
					}
					ran++
					if ran >= 3 {
						break
					}
				}
			}
			cancel()
		}
	}
}

func parseLogLevel(lvl string) slog.Level {
	switch lvl {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
