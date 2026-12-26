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
	"homenet-monitor/internal/model"
	"homenet-monitor/internal/probe"
	"homenet-monitor/internal/retention"
	"homenet-monitor/internal/scheduler"
	"homenet-monitor/internal/store"
	"homenet-monitor/internal/store/sqlite"
	"homenet-monitor/internal/sysmon"
	"homenet-monitor/web"
)

func main() {
	cfg := config.Load()

	// Ensure Asia/Shanghai or user-configured timezone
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
				// Seed default templates if targets table is empty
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

	incEngine := events.NewEngine(st, func(eventType string, inc model.Incident) {
		sseHub.Broadcast(eventType, inc)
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

	staticFS, _ := web.DistFS()
	srv := api.NewServer(api.Dependencies{
		Config:   cfg,
		Store:    st,
		Auth:     authMgr,
		Box:      box,
		Sched:    sched,
		Engine:   incEngine,
		RetMgr:   retMgr,
		SysMon:   sysMon,
		SSE:      sseHub,
		StaticFS: staticFS,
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
	sseHub.Close()
	_ = httpSrv.Shutdown(ctx)
	sched.Stop()
	batcher.Flush(ctx)
	slog.Info("shutdown complete")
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
