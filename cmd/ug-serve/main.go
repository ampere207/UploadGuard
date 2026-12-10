// Command ug-serve serves canonical outputs on the separate content site (spec §8.10).
// Listens on UG_SERVE_ADDR (default 0.0.0.0:8081) with a read-only storage principal.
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

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/internal/serve"
	"github.com/ampere207/uploadguard/internal/storage"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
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
	store, err := storage.New(storage.Config{Endpoint: os.Getenv("UG_S3_ENDPOINT"),
		AccessKey: os.Getenv("UG_SERVE_S3_ACCESS_KEY"), SecretKey: os.Getenv("UG_SERVE_S3_SECRET_KEY")})
	if err != nil {
		log.Error("storage", "err", err)
		return 1
	}
	s, err := serve.New(env("UG_POLICY_DIR", "policies"), pool, store, signer, log)
	if err != nil {
		log.Error("serve", "err", err)
		return 1
	}
	srv := &http.Server{Addr: env("UG_SERVE_ADDR", "0.0.0.0:8081"), Handler: s.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("ug-serve listening", "addr", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("listen", "err", err)
		return 1
	}
	return 0
}
