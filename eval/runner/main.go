// Command runner uploads every corpus manifest entry through a running ug-api, checks
// the verdict against the expectation, collects latency and sandbox peak memory, and
// writes eval/report/results.json and REPORT.md (spec §14.1, §14.7).
//
//	go run ./eval/runner -key $KEY [-api http://127.0.0.1:8080] [-manifest eval/corpus/manifest.yaml]
//	go run ./eval/runner -report-only   # re-render REPORT.md from saved JSON
//
// Needs UG_DATABASE_URL to read sandbox stats (optional; skipped if unset).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/eval/corpus/manifest"
	"github.com/ampere207/uploadguard/eval/report"
)

type view struct {
	FileID  string `json:"file_id"`
	Status  string `json:"status"`
	Verdict *struct {
		Verdict string   `json:"verdict"`
		Reasons []string `json:"reasons"`
		Removed []struct {
			Category string `json:"category"`
		} `json:"removed"`
		OutputType string `json:"output_type"`
	} `json:"verdict"`
}

type client struct {
	api, key string
	hc       *http.Client
}

func (c *client) do(req *http.Request) (*http.Response, []byte, error) {
	req.Header.Set("Authorization", "Bearer "+c.key)
	for attempt := 0; ; attempt++ {
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, nil, err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 20 && req.GetBody != nil {
			s, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			time.Sleep(time.Duration(max(s, 1)) * time.Second)
			req.Body, _ = req.GetBody()
			continue
		}
		return resp, b, nil
	}
}

func (c *client) upload(profile, path, ctype string, data []byte) (int, view, time.Duration, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("profile", profile)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename=%q`, filepath.Base(path)))
	h.Set("Content-Type", ctype)
	part, _ := w.CreatePart(h)
	_, _ = part.Write(data)
	_ = w.Close()
	body := buf.Bytes()
	req, _ := http.NewRequest(http.MethodPost, c.api+"/v1/files", bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	req.Header.Set("Content-Type", w.FormDataContentType())
	start := time.Now()
	resp, b, err := c.do(req)
	if err != nil {
		return 0, view{}, 0, err
	}
	var v view
	_ = json.Unmarshal(b, &v)
	// 202: still processing (sync wait elapsed) → poll until terminal.
	for i := 0; resp.StatusCode == http.StatusAccepted && v.FileID != "" && i < 600; i++ {
		time.Sleep(100 * time.Millisecond)
		req, _ := http.NewRequest(http.MethodGet, c.api+"/v1/files/"+v.FileID, nil)
		r2, b2, err := c.do(req)
		if err != nil {
			return 0, v, 0, err
		}
		var v2 view
		if json.Unmarshal(b2, &v2) == nil && v2.Verdict != nil {
			return r2.StatusCode, v2, time.Since(start), nil
		}
	}
	return resp.StatusCode, v, time.Since(start), nil
}

func (c *client) contentURL(id string) string {
	req, _ := http.NewRequest(http.MethodGet, c.api+"/v1/files/"+id+"/content-url", nil)
	resp, b, err := c.do(req)
	if err != nil || resp.StatusCode != 200 {
		return ""
	}
	var m struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(b, &m)
	return m.URL
}

func main() {
	api := flag.String("api", "http://127.0.0.1:8080", "ug-api base URL")
	key := flag.String("key", os.Getenv("UG_EVAL_KEY"), "API key (files:write, files:read)")
	mpath := flag.String("manifest", "eval/corpus/manifest.yaml", "corpus manifest")
	outDir := flag.String("out", "eval/report", "report directory")
	reportOnly := flag.Bool("report-only", false, "only re-render REPORT.md")
	flag.Parse()
	if *reportOnly {
		must(report.WriteMarkdown(*outDir))
		return
	}
	if *key == "" {
		fmt.Fprintln(os.Stderr, "runner: -key (or UG_EVAL_KEY) is required")
		os.Exit(1)
	}
	entries, err := manifest.Load(*mpath)
	must(err)
	root := filepath.Dir(*mpath)
	c := &client{api: *api, key: *key, hc: &http.Client{Timeout: 120 * time.Second}}

	var db *pgxpool.Pool
	if u := os.Getenv("UG_DATABASE_URL"); u != "" {
		db, _ = pgxpool.New(context.Background(), u)
	}
	run := report.Run{StartedAt: time.Now(), API: *api}
	for i, e := range entries {
		data, err := os.ReadFile(filepath.Join(root, e.Path))
		must(err)
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != e.SHA256 {
			fmt.Fprintf(os.Stderr, "runner: %s: %v (run `make corpus`)\n", e.Path, manifest.ErrMismatch)
			os.Exit(1)
		}
		fr := report.FileResult{Path: e.Path, Kind: e.Kind, Category: e.Category, Profile: e.Profile,
			Expected: e.Expect.Verdict, SizeBytes: int64(len(data)), MustNotRun: e.Expect.MustNotExecute}
		st, v, lat, err := c.upload(e.Profile, e.Path, e.DeclaredType, data)
		fr.LatencyMS = lat.Milliseconds()
		act := manifest.Actual{Verdict: "ERROR"}
		switch {
		case err != nil:
			fr.Mismatch = "request failed: " + err.Error()
		case v.Verdict == nil:
			fr.Mismatch = fmt.Sprintf("HTTP %d without verdict", st)
		default:
			act.Verdict, act.Reasons = v.Verdict.Verdict, v.Verdict.Reasons
			for _, r := range v.Verdict.Removed {
				act.Removed = append(act.Removed, r.Category)
			}
			fr.FileID, fr.OutputType = v.FileID, v.Verdict.OutputType
		}
		fr.Verdict, fr.Reasons, fr.Removed = act.Verdict, act.Reasons, act.Removed
		if fr.Mismatch == "" {
			if err := e.Expect.Match(act); err != nil {
				fr.Mismatch = err.Error()
			} else {
				fr.Pass = true
			}
		}
		if fr.FileID != "" && (act.Verdict == "CLEAN" || act.Verdict == "SANITIZED") {
			fr.ContentURL = c.contentURL(fr.FileID)
		}
		if db != nil && fr.FileID != "" {
			var stats []byte
			var handler string
			var pages *int
			_ = db.QueryRow(context.Background(), `SELECT coalesce(sandbox_stats,'[]'), handler, (stats->>'pages')::int FROM verdicts WHERE file_id=$1 AND is_current`, fr.FileID).
				Scan(&stats, &handler, &pages)
			var ss []struct {
				Peak int64 `json:"peak_memory_bytes"`
			}
			_ = json.Unmarshal(stats, &ss)
			for _, s := range ss {
				fr.PeakMemory = max(fr.PeakMemory, s.Peak)
			}
			fr.Handler = handler
			if pages != nil {
				fr.Pages = *pages
			}
		}
		status := "ok  "
		if !fr.Pass {
			status = "FAIL"
		}
		fmt.Printf("[%3d/%d] %s %-9s %5dms %s\n", i+1, len(entries), status, fr.Verdict, fr.LatencyMS, e.Path)
		run.Files = append(run.Files, fr)
	}
	must(os.MkdirAll(*outDir, 0o755))
	must(report.Save(filepath.Join(*outDir, "results.json"), run))
	must(report.WriteMarkdown(*outDir))
	fails := 0
	for _, f := range run.Files {
		if !f.Pass {
			fails++
		}
	}
	fmt.Printf("%d files, %d mismatches; wrote %s\n", len(run.Files), fails, filepath.Join(*outDir, "REPORT.md"))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "runner:", err)
		os.Exit(1)
	}
}
