// Command ug-orchestrator runs sandboxed jobs (spec §7.2, §8.3).
//
//	ug-orchestrator selftest           run the sandbox self-test, print the report
//	ug-orchestrator run-job < job.json run the self-test, then process one job
//	ug-orchestrator serve              consume the Redis Streams queue, bridge
//	                                   presigned uploads, expire stale uploads
//
// It must run inside a delegated cgroup v2 subtree, e.g.
//
//	systemd-run --user --scope -p Delegate=yes ug-orchestrator serve
//
// If the self-test fails the orchestrator refuses to process jobs (exit 3). In serve
// mode the self-test is repeated periodically; a failure stops processing until a
// later run passes, and the result is published for ug-api's /readyz.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/ampere207/uploadguard/internal/jobs"
	"github.com/ampere207/uploadguard/internal/queue"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/storage"
)

func main() { os.Exit(run(os.Args[1:])) }

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type app struct {
	log       *slog.Logger
	m         *sandbox.Manager
	binDir    string
	workDir   string
	canary    string
	resvg     string
	pdftoppm  string
	pdftotext string
	pipeline  *jobs.Pipeline
}

func (a *app) selftest(ctx context.Context) sandbox.Report {
	if a.m == nil {
		return sandbox.Report{Error: "sandbox manager unavailable"}
	}
	return sandbox.SelfTest(ctx, a.m, a.canary, []string{a.resvg, a.pdftoppm, a.pdftotext}, a.workDir)
}

func run(args []string) int {
	if len(args) != 1 || (args[0] != "selftest" && args[0] != "run-job" && args[0] != "serve") {
		fmt.Fprintln(os.Stderr, "usage: ug-orchestrator selftest | run-job < job.json | serve")
		return 1
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	exe, _ := os.Executable()
	a := &app{log: log, binDir: filepath.Dir(exe)}
	a.workDir = env("UG_WORK_DIR", filepath.Join(os.TempDir(), "uploadguard-"+fmt.Sprint(os.Getuid())))
	a.canary = env("UG_CANARY_BIN", filepath.Join(a.binDir, "ug-worker-canary"))
	a.resvg = env("UG_RESVG_BIN", filepath.Join(a.binDir, "resvg"))
	a.pdftoppm = env("UG_PDFTOPPM_BIN", "/usr/bin/pdftoppm")
	a.pdftotext = env("UG_PDFTOTEXT_BIN", "/usr/bin/pdftotext")
	if err := os.MkdirAll(a.workDir, 0o700); err != nil {
		log.Error("work dir", "err", err)
		return 1
	}

	// Sandbox first: no manager or failing self-test → refuse (fail closed).
	rep := sandbox.Report{Error: "not run"}
	m, err := sandbox.NewManager(os.Getenv("UG_CGROUP"))
	if err != nil {
		rep.Error = err.Error()
	} else {
		a.m = m
		rep = a.selftest(ctx)
	}
	if args[0] == "selftest" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if !rep.OK {
			return 3
		}
		return 0
	}
	if !rep.OK {
		log.Error("refusing to process jobs: sandbox self-test failed", "error", rep.Error)
		return 3
	}

	pool, err := pgxpool.New(ctx, os.Getenv("UG_DATABASE_URL"))
	if err != nil {
		log.Error("database", "err", err)
		return 1
	}
	defer pool.Close()
	store, err := storage.New(storage.Config{
		Endpoint:  os.Getenv("UG_S3_ENDPOINT"),
		AccessKey: os.Getenv("UG_ORCH_S3_ACCESS_KEY"),
		SecretKey: os.Getenv("UG_ORCH_S3_SECRET_KEY"),
	})
	if err != nil {
		log.Error("storage", "err", err)
		return 1
	}
	a.pipeline, err = jobs.New(jobs.Config{
		PolicyDir:    env("UG_POLICY_DIR", "policies"),
		WorkDir:      a.workDir,
		WorkerBin:    env("UG_WORKER_BIN", filepath.Join(a.binDir, "ug-worker")),
		ResvgBin:     a.resvg,
		PdftoppmBin:  a.pdftoppm,
		PdftotextBin: a.pdftotext,
	}, pool, store, m, log)
	if err != nil {
		log.Error("pipeline", "err", err)
		return 1
	}
	a.pipeline.SetSelfTest(rep)

	if args[0] == "serve" {
		return a.serve(ctx, rep)
	}
	return a.runJob(ctx)
}

func (a *app) runJob(ctx context.Context) int {
	var job jobs.Job
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&job); err != nil {
		a.log.Error("read job", "err", err)
		return 1
	}
	out, err := a.pipeline.Process(ctx, job)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	if errors.Is(err, jobs.ErrNotReady) {
		return 3
	}
	if err != nil {
		return 1
	}
	return 0
}

func (a *app) serve(ctx context.Context, rep sandbox.Report) int {
	rdb := redis.NewClient(&redis.Options{Addr: env("UG_REDIS_ADDR", "127.0.0.1:56379")})
	defer rdb.Close()
	if err := rdb.Ping(ctx).Err(); err != nil {
		a.log.Error("redis", "err", err)
		return 1
	}
	host, _ := os.Hostname()
	q := queue.New(rdb, fmt.Sprintf("%s-%d", host, os.Getpid()))
	if err := q.EnsureGroup(ctx); err != nil {
		a.log.Error("queue", "err", err)
		return 1
	}
	conc, _ := strconv.Atoi(env("UG_MAX_CONCURRENT_JOBS", strconv.Itoa(runtime.NumCPU())))
	r := &jobs.Runner{P: a.pipeline, Q: q, RDB: rdb, MaxConcurrent: conc}

	publish := func(rep sandbox.Report) {
		b, _ := json.Marshal(map[string]any{"ok": rep.OK, "at": time.Now().UTC(), "error": rep.Error})
		_ = rdb.Set(ctx, queue.SelfTestKey, b, 15*time.Minute).Err()
	}
	publish(rep)
	go func() { // periodic self-test; a failure stops processing (fail closed)
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rep := a.selftest(ctx)
				a.pipeline.SetSelfTest(rep)
				publish(rep)
				if !rep.OK {
					a.log.Error("periodic self-test failed; processing paused", "error", rep.Error)
				}
			}
		}
	}()
	go r.Bridge(ctx)
	go r.Sweep(ctx, 30*time.Second, 10*time.Minute)
	a.log.Info("orchestrator serving", "max_concurrent_jobs", conc)
	r.Consume(ctx)
	return 0
}
