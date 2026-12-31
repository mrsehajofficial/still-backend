package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"github.com/stillapp/still/backend/internal/calls"
	"github.com/stillapp/still/backend/internal/cleanup"
	"github.com/stillapp/still/backend/internal/config"
	"github.com/stillapp/still/backend/internal/db"
	"github.com/stillapp/still/backend/internal/mailer"
	"github.com/stillapp/still/backend/internal/media"
	"github.com/stillapp/still/backend/internal/messages"
	"github.com/stillapp/still/backend/internal/observability"
	"github.com/stillapp/still/backend/internal/push"
	"github.com/stillapp/still/backend/internal/ratelimit"
	"github.com/stillapp/still/backend/internal/realtime"
	"github.com/stillapp/still/backend/internal/server"
)

func main() {
	log := observability.NewLogger()
	cfg, err := config.Load()
	if err != nil {
		log.Error("config_load_failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Error("postgres_connect_failed", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := db.Migrate(ctx, pool); err != nil {
		log.Error("migration_failed", "err", err)
		os.Exit(1)
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.RedisAddr,
		Password: cfg.RedisPassword,
	})
	defer func() { _ = rdb.Close() }()
	if err := rdb.Ping(ctx).Err(); err != nil {
		log.Warn("redis_ping_failed_continuing_degraded", "err", err)
	}

	reg := prometheus.NewRegistry()
	metrics := observability.NewMetrics(reg)
	limiter := ratelimit.New(rdb)
	msgsSvc := messages.NewService(pool)
	callsSvc := calls.NewService(pool, rdb, cfg.TURNURLs, cfg.TURNSharedSecret, cfg.TURNCredTTL)
	mediaH, err := media.NewHandler(pool, cfg.StorageDriver, cfg.LocalBlobDir, cfg.PublicBaseURL, cfg.BlobSigningKey, cfg.MaxUploadBytes)
	if err != nil {
		log.Error("media_init_failed", "err", err)
		os.Exit(1)
	}
	mediaH.SetLogger(log)
	if cfg.StorageDriver == "s3" {
		s3Store, sErr := media.NewS3Store(media.S3Config{
			Endpoint:       cfg.S3Endpoint,
			PublicEndpoint: cfg.S3PublicEndpoint,
			Bucket:         cfg.S3Bucket,
			Region:         cfg.S3Region,
			AccessKey:      cfg.S3AccessKey,
			SecretKey:      cfg.S3SecretKey,
		})
		if sErr != nil {
			log.Error("s3_storage_init_failed", "err", sErr)
			os.Exit(1)
		}
		mediaH.SetS3Store(s3Store)
		log.Info("s3_storage_enabled", "bucket", cfg.S3Bucket, "region", cfg.S3Region)
	}

	var pushSender push.Sender
	var fcmCreds []byte
	switch {
	case cfg.FCMCredsJSON != "":
		fcmCreds = []byte(cfg.FCMCredsJSON)
	case cfg.FCMCredsFile != "":
		raw, rErr := os.ReadFile(cfg.FCMCredsFile)
		if rErr != nil {
			log.Error("fcm_credentials_file_read_failed", "path", cfg.FCMCredsFile, "err", rErr)
		} else {
			fcmCreds = raw
		}
	}
	if len(fcmCreds) > 0 {
		fcm, fErr := push.NewFCMSender(cfg.FCMProjectID, fcmCreds, log, func(deadToken string) {
			_, _ = pool.Exec(context.Background(), `UPDATE devices SET fcm_token = NULL WHERE fcm_token = $1`, deadToken)
		})
		if fErr != nil {
			log.Error("fcm_init_failed_falling_back_to_noop", "err", fErr)
			pushSender = push.NewNoopSender(log)
		} else {
			log.Info("fcm_push_enabled", "project_id", cfg.FCMProjectID)
			pushSender = fcm
		}
	} else {
		log.Info("fcm_push_disabled_no_credentials")
		pushSender = push.NewNoopSender(log)
	}

	hub := realtime.NewHub(pool, rdb, cfg.JWTPublicKey, msgsSvc, callsSvc, pushSender, metrics, log)
	hub.Start(ctx)
	defer hub.Stop()

	blobDir := ""
	if cfg.StorageDriver == "local" {
		blobDir = cfg.LocalBlobDir
	}
	cleanupWorker := cleanup.NewWorker(pool, blobDir, time.Hour, log)
	if cfg.StorageDriver == "s3" {
		cleanupWorker.SetExternalUploadVerifier(mediaH.VerifyAndConsumeS3Upload)
	}
	cleanupWorker.Start(ctx)

	var mailSender mailer.Sender
	if cfg.MailCoreAPIKey != "" {
		mailSender = mailer.NewMailCoreSender(cfg.MailCoreAPIURL, cfg.MailCoreAPIKey, cfg.MailCoreFrom, log)
		log.Info("mailcore_mailer_enabled", "from", cfg.MailCoreFrom, "require_verify", cfg.RequireEmailVerification)
	} else {
		smtpSender := mailer.NewSMTPSender(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUser, cfg.SMTPPass, cfg.SMTPFrom, log)
		mailSender = smtpSender
		if smtpSender.Enabled() {
			log.Info("smtp_mailer_enabled", "host", cfg.SMTPHost, "require_verify", cfg.RequireEmailVerification)
		} else {
			log.Info("mailer_disabled_no_credentials")
		}
	}

	router := server.NewRouter(server.Dependencies{
		Cfg:     cfg,
		Pool:    pool,
		Redis:   rdb,
		Hub:     hub,
		Msgs:    msgsSvc,
		Media:   mediaH,
		Limiter: limiter,
		Metrics: metrics,
		Mailer:  mailSender,
	})

	apiSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	metricsSrv := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Info("still_metrics_listening", "addr", cfg.MetricsAddr)
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("metrics_server_error", "err", err)
		}
	}()

	go func() {
		log.Info("still_api_listening", "addr", cfg.Addr, "dev_mode", cfg.DevMode, "storage", cfg.StorageDriver)
		if err := apiSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("api_server_error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("shutting_down")
	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = apiSrv.Shutdown(shCtx)
	_ = metricsSrv.Shutdown(shCtx)
}
