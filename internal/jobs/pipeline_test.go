//go:build linux && sandbox

// End-to-end pipeline test (spec §8.3, Phase 1 acceptance). Needs `make compose-up
// migrate`, a delegated cgroup and the worker binaries; run via `make test-sandbox`.
// Skips with the reason if any prerequisite is missing; never silently passes.
package jobs

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/storage"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
	"github.com/ampere207/uploadguard/internal/verdict"
)

type rig struct {
	p        *Pipeline
	db       *pgxpool.Pool
	api, orc *storage.Client
}

func setup(t *testing.T) rig {
	t.Helper()
	for _, k := range []string{"UG_DATABASE_URL", "UG_S3_ENDPOINT", "UG_WORKER_BIN", "UG_CANARY_BIN", "UG_POLICY_DIR"} {
		if os.Getenv(k) == "" {
			t.Skipf("SKIP: %s not set; run `make test-sandbox`", k)
		}
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, os.Getenv("UG_DATABASE_URL"))
	if err == nil {
		err = db.Ping(ctx)
	}
	if err != nil {
		t.Skipf("SKIP: database unreachable (%v); run `make compose-up migrate`", err)
	}
	t.Cleanup(db.Close)
	mk := func(ak, sk string) *storage.Client {
		c, err := storage.New(storage.Config{Endpoint: os.Getenv("UG_S3_ENDPOINT"), AccessKey: os.Getenv(ak), SecretKey: os.Getenv(sk)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	m, err := sandbox.NewManager("")
	if err != nil {
		t.Skipf("SKIP: no delegated cgroup (%v)", err)
	}
	r := rig{db: db, api: mk("UG_API_S3_ACCESS_KEY", "UG_API_S3_SECRET_KEY"), orc: mk("UG_ORCH_S3_ACCESS_KEY", "UG_ORCH_S3_SECRET_KEY")}
	r.p, err = New(Config{PolicyDir: os.Getenv("UG_POLICY_DIR"), WorkDir: t.TempDir(), WorkerBin: os.Getenv("UG_WORKER_BIN")},
		db, r.orc, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// ingest mimics ug-api: API principal writes quarantine, file row QUEUED.
func (r rig) ingest(t *testing.T, profile string, b []byte) Job {
	t.Helper()
	ctx := context.Background()
	fid, _ := uuid.NewV7()
	key, _ := storage.Key("t_test", fid.String(), "original")
	if err := r.api.Put(ctx, storage.BucketQuarantine, key, bytes.NewReader(b), int64(len(b)), "application/octet-stream", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ('t_test','t_test') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Exec(ctx, `INSERT INTO files (id, tenant_id, profile, status, quarantine_key) VALUES ($1,'t_test',$2,'QUEUED',$3)`,
		fid, profile, key); err != nil {
		t.Fatal(err)
	}
	return Job{JobID: uuid.NewString(), FileID: fid.String(), TenantID: "t_test", Profile: profile, QuarantineKey: key, Attempt: 1}
}

func (r rig) status(t *testing.T, fileID string) string {
	var s string
	if err := r.db.QueryRow(context.Background(), `SELECT status FROM files WHERE id=$1 AND tenant_id='t_test'`, fileID).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRefusesWithoutSelfTest(t *testing.T) {
	r := setup(t)
	job := r.ingest(t, "media", tf.PNG())
	if _, err := r.p.Process(context.Background(), job); err != ErrNotReady {
		t.Fatalf("want ErrNotReady, got %v", err)
	}
	r.p.SetSelfTest(sandbox.Report{OK: false})
	if _, err := r.p.Process(context.Background(), job); err != ErrNotReady {
		t.Fatalf("failing self-test must refuse, got %v", err)
	}
	if s := r.status(t, job.FileID); s != "QUEUED" {
		t.Fatalf("job must stay QUEUED, is %s", s)
	}
}

func TestPipeline(t *testing.T) {
	r := setup(t)
	r.p.SetSelfTest(sandbox.Report{OK: true}) // the real self-test is covered in internal/sandbox
	png := tf.PNG()
	cases := []struct {
		name, profile string
		in            []byte
		want          verdict.Verdict
		code          verdict.ReasonCode
	}{
		{"valid png", "media", png, verdict.Clean, ""},
		{"animated gif", "media", tf.GIF(4), verdict.Sanitized, ""},
		{"png trailing bytes", "media", append(append([]byte{}, png...), "tail"...), verdict.Rejected, verdict.TypeAmbiguous},
		{"png appended zip", "media", tf.AppendZIP(png), verdict.Rejected, verdict.TypeAmbiguous},
		{"text renamed jpg", "media", tf.Text(), verdict.Rejected, verdict.TypeNotAllowed},
		{"pdf strict validate (Phase 3)", "document", tf.PDFDoc(tf.PDFSpec{}), verdict.Sanitized, ""},
		{"pdf with JavaScript", "document", tf.PDFDoc(tf.PDFSpec{Catalog: "/OpenAction 7 0 R", Extra: []string{"<< /S /JavaScript /JS (app.alert('ug-test')) >>"}}), verdict.Rejected, verdict.PDFActiveContent},
		{"pixel bomb", "media", tf.PixelBombPNG(100000, 100000), verdict.Rejected, verdict.ImgDimensions},
		{"decompression bomb → OOM", "media", tf.LargeGrayPNG(8000, 5000), verdict.Rejected, verdict.SbxOOM},
	}
	ctx := context.Background()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			job := r.ingest(t, c.profile, c.in)
			out, err := r.p.Process(ctx, job)
			if err != nil {
				t.Fatalf("process: %v", err)
			}
			if out.Status != c.want || (c.code != "" && !slices.Contains(out.Reasons, c.code)) {
				t.Fatalf("got %s %v, want %s %s", out.Status, out.Reasons, c.want, c.code)
			}
			if s := r.status(t, job.FileID); s != string(c.want) {
				t.Fatalf("db status %s, want %s", s, c.want)
			}
			if c.want == verdict.Rejected {
				return
			}
			obj, err := r.orc.Get(ctx, storage.BucketClean, out.Outputs["original"])
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(io.LimitReader(obj, 16<<20))
			obj.Close()
			if err != nil {
				t.Fatal(err)
			}
			if d := detect.Detect(bytes.NewReader(b), int64(len(b)), detect.Limits{}); !d.OK() || d.Type != out.OutputType {
				t.Fatalf("promoted object does not re-detect as %s", out.OutputType)
			}
			if bytes.Equal(b, c.in) {
				t.Fatal("original bytes were promoted")
			}
		})
	}
}

// TestBucketSeparation checks spec §8.2: the API principal cannot write ug-clean.
func TestBucketSeparation(t *testing.T) {
	r := setup(t)
	k, _ := storage.Key("t_test", uuid.NewString(), "original")
	if err := r.api.Put(context.Background(), storage.BucketClean, k, bytes.NewReader([]byte("x")), 1, "text/plain", nil); err == nil {
		t.Fatal("API principal wrote to ug-clean")
	}
}
