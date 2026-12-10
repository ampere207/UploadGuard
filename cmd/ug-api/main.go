// Command ug-api is the ingest API (spec §8.1, §10). The public listener
// (UG_API_ADDR, default 0.0.0.0:8080) serves /v1; /healthz and /readyz are served on
// an internal listener only (UG_OPS_ADDR, default 127.0.0.1:8090).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/ampere207/uploadguard/internal/api"
	"github.com/ampere207/uploadguard/internal/serve"
	"github.com/ampere207/uploadguard/internal/storage"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int64) int64 {
	if v, err := strconv.ParseInt(os.Getenv(k), 10, 64); err == nil && v > 0 {
		return v
	}
	return def
}

func main() { os.Exit(run()) }

func run() int {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	signer, err := serve.ParseKeys(os.Getenv("UG_URL_SIGNING_KEYS"))
	if err != nil {
		log.Error("UG_URL_SIGNING_KEYS", "err", err)
		return 1
	}
	pool, err := pgxpool.New(ctx, os.Getenv("UG_DATABASE_URL"))
	if err != nil {
		log.Error("database", "err", err)
		return 1
	}
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: env("UG_REDIS_ADDR", "127.0.0.1:56379")})
	defer rdb.Close()
	store, err := storage.New(storage.Config{Endpoint: os.Getenv("UG_S3_ENDPOINT"),
		AccessKey: os.Getenv("UG_API_S3_ACCESS_KEY"), SecretKey: os.Getenv("UG_API_S3_SECRET_KEY")})
	if err != nil {
		log.Error("storage", "err", err)
		return 1
	}
	srv, err := api.New(api.Config{
		PolicyDir:      env("UG_POLICY_DIR", "policies"),
		TempDir:        env("UG_API_TMP", filepath.Join(os.TempDir(), fmt.Sprintf("ug-api-%d", os.Getuid()))),
		ContentBaseURL: env("UG_CONTENT_BASE_URL", "http://ugcontent.test:8081"),
		S3HealthURL:    "http://" + os.Getenv("UG_S3_ENDPOINT") + "/minio/health/live",
		SyncWait:       time.Duration(envInt("UG_SYNC_WAIT_MS", 5000)) * time.Millisecond,
		KeyRPM:         envInt("UG_RL_KEY_RPM", 120),
		TenantRPM:      envInt("UG_RL_TENANT_RPM", 600),
		TenantBPM:      envInt("UG_RL_TENANT_BYTES_PER_MIN", 1<<30),
	}, pool, rdb, store, signer, log)
	if err != nil {
		log.Error("api", "err", err)
		return 1
	}

	public := api.HTTPServer(env("UG_API_ADDR", "0.0.0.0:8080"), srv.Handler())
	ops := api.HTTPServer(env("UG_OPS_ADDR", "127.0.0.1:8090"), srv.OpsHandler())
	errc := make(chan error, 2)
	for _, s := range []*http.Server{public, ops} {
		go func(s *http.Server) { errc <- s.ListenAndServe() }(s)
	}
	log.Info("ug-api listening", "public", public.Addr, "ops", ops.Addr)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("listen", "err", err)
		}
	}
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	_ = public.Shutdown(sctx)
	_ = ops.Shutdown(sctx)
	return 0
}
