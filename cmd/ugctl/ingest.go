package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/internal/auth"
	"github.com/ampere207/uploadguard/internal/jobs"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/storage"
)

var tenantRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ingest simulates ug-api (Phase 2) for local runs: it stores the upload in
// quarantine with the API principal (which cannot touch ug-clean), creates the file
// record as QUEUED and prints the job message for `ug-orchestrator run-job`.
// The filename is never used: keys are random IDs.
func ingest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := fs.String("tenant", "t_dev", "tenant id")
	profile := fs.String("profile", "", "profile name")
	dir := fs.String("policy-dir", "policies", "policy directory")
	declared := fs.String("declared-type", "", "declared Content-Type (audit/mismatch only)")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 || !profileRe.MatchString(*profile) || !tenantRe.MatchString(*tenant) {
		fmt.Fprintln(stderr, "usage: ugctl ingest <file> --profile <name> [--tenant t_dev] [--declared-type mime]")
		return 1
	}
	pol, err := policy.LoadProfile(filepath.Join(*dir, *profile+".yaml"))
	if err != nil {
		fmt.Fprintln(stderr, "load policy:", err)
		return 1
	}
	f, err := os.Open(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, "open input failed")
		return 1
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		fmt.Fprintln(stderr, "input must be a regular file")
		return 1
	}
	if st.Size() > int64(pol.MaxInputBytes) {
		fmt.Fprintln(stderr, "rejected at ingest: UG-SIZE-001")
		return 2
	}

	ctx := context.Background()
	fileID, err := uuid.NewV7()
	if err != nil {
		return 1
	}
	jobID, err := uuid.NewRandomFromReader(rand.Reader)
	if err != nil {
		return 1
	}
	key, err := storage.Key(*tenant, fileID.String(), "original")
	if err != nil {
		return 1
	}
	store, err := storage.New(storage.Config{
		Endpoint:  os.Getenv("UG_S3_ENDPOINT"),
		AccessKey: os.Getenv("UG_API_S3_ACCESS_KEY"),
		SecretKey: os.Getenv("UG_API_S3_SECRET_KEY"),
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := store.Put(ctx, storage.BucketQuarantine, key, f, st.Size(), "application/octet-stream", nil); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	conn, err := pgx.Connect(ctx, os.Getenv("UG_DATABASE_URL"))
	if err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	defer conn.Close(ctx)
	var decl any
	if *declared != "" {
		decl = *declared
	}
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, $1) ON CONFLICT DO NOTHING`, *tenant); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO files (id, tenant_id, profile, status, declared_type, input_size, quarantine_key)
			VALUES ($1, $2, $3, 'QUEUED', $4, $5, $6)`, fileID, *tenant, *profile, decl, st.Size(), key)
		return err
	})
	if err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	_ = json.NewEncoder(stdout).Encode(jobs.Job{
		JobID: jobID.String(), FileID: fileID.String(), TenantID: *tenant, Profile: *profile,
		PolicyVersion: pol.Version, QuarantineKey: key, Attempt: 1,
	})
	return 0
}

// apikey creates an API key (dev/admin bootstrap until the admin API exists). The
// plaintext key is printed once and never stored.
func apikey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apikey create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := fs.String("tenant", "", "tenant id")
	scopes := fs.String("scopes", "files:write,files:read", "comma-separated scopes")
	if err := fs.Parse(args); err != nil || !tenantRe.MatchString(*tenant) {
		fmt.Fprintln(stderr, "usage: ugctl apikey create --tenant <id> [--scopes files:write,files:read]")
		return 1
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("UG_DATABASE_URL"))
	if err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, $1) ON CONFLICT DO NOTHING`, *tenant); err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	key, err := auth.Create(ctx, pool, *tenant, strings.Split(*scopes, ","))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, key)
	return 0
}
