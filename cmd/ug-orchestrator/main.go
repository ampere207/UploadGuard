// Command ug-orchestrator runs sandboxed jobs (spec §7.2, §8.3).
//
//	ug-orchestrator selftest           run the sandbox self-test, print the report
//	ug-orchestrator run-job < job.json run the self-test, then process one job
//
// Phase 1 has no queue consumer yet (Phase 2); `ugctl ingest … | ug-orchestrator
// run-job` drives one job end to end. Run it inside a delegated cgroup:
//
//	systemd-run --user --scope -p Delegate=yes ug-orchestrator …
//
// If the self-test fails the orchestrator refuses to process jobs (exit 3).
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
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/internal/jobs"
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

func run(args []string) int {
	if len(args) != 1 || (args[0] != "selftest" && args[0] != "run-job") {
		fmt.Fprintln(os.Stderr, "usage: ug-orchestrator selftest | run-job < job.json")
		return 1
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	exe, _ := os.Executable()
	binDir := filepath.Dir(exe)
	workDir := env("UG_WORK_DIR", filepath.Join(os.TempDir(), "uploadguard-"+fmt.Sprint(os.Getuid())))
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		log.Error("work dir", "err", err)
		return 1
	}

	// Sandbox first: no manager or failing self-test → refuse (fail closed).
	rep := sandbox.Report{Error: "not run"}
	m, err := sandbox.NewManager(os.Getenv("UG_CGROUP"))
	if err != nil {
		rep.Error = err.Error()
	} else {
		rep = sandbox.SelfTest(ctx, m, env("UG_CANARY_BIN", filepath.Join(binDir, "ug-worker-canary")), workDir)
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

	var job jobs.Job
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&job); err != nil {
		log.Error("read job", "err", err)
		return 1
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
	p, err := jobs.New(jobs.Config{
		PolicyDir: env("UG_POLICY_DIR", "policies"),
		WorkDir:   workDir,
		WorkerBin: env("UG_WORKER_BIN", filepath.Join(binDir, "ug-worker")),
	}, pool, store, m, log)
	if err != nil {
		log.Error("pipeline", "err", err)
		return 1
	}
	p.SetSelfTest(rep)
	out, err := p.Process(ctx, job)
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
