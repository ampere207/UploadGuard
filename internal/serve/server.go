// Package serve implements ug-serve (spec §8.10): it serves canonical outputs from the
// clean bucket on a separate registrable domain, with a fixed header policy,
// content-addressed public URLs and HMAC-signed private URLs.
//
// Handles untrusted input: yes (URLs, query strings). Bytes served are only our own
// canonical outputs, integrity-checked against the recorded SHA-256 before sending.
package serve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/internal/audit"
	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/storage"
)

// CSP is the content security policy on every response (spec §8.10).
const CSP = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox"

// MaxSignedURLTTL bounds exp in signed URLs (spec: TTL 60-300 s).
const MaxSignedURLTTL = 300 * time.Second

var (
	variantRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	shaRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Server serves clean objects.
type Server struct {
	db       *pgxpool.Pool
	store    *storage.Client // ug-serve principal: read-only on ug-clean
	signer   *Signer
	log      *slog.Logger
	policies map[string]*policy.Policy
	now      func() time.Time
}

// New loads profile policies from dir.
func New(dir string, db *pgxpool.Pool, store *storage.Client, signer *Signer, log *slog.Logger) (*Server, error) {
	s := &Server{db: db, store: store, signer: signer, log: log, policies: map[string]*policy.Policy{}, now: time.Now}
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	for _, f := range files {
		p, err := policy.LoadProfile(f)
		if err != nil {
			return nil, err
		}
		s.policies[p.Profile] = p
	}
	if len(s.policies) == 0 {
		return nil, errors.New("serve: no policies loaded")
	}
	return s, nil
}

// Headers returns the full response header policy for an output. Content-Type is
// always the canonical type recorded by the orchestrator; the download filename is
// derived from the file id, never from user input.
func Headers(contentType, fileID, access, disposition string) http.Header {
	h := http.Header{}
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", CSP)
	h.Set("Referrer-Policy", "no-referrer")
	raster := contentType == detect.TypePNG || contentType == detect.TypeJPEG
	if !raster {
		h.Set("X-Frame-Options", "DENY")
	}
	if access == "public" {
		h.Set("Cross-Origin-Resource-Policy", "cross-origin")
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "private, no-store")
	}
	if raster && disposition == "inline" {
		h.Set("Content-Disposition", "inline")
	} else {
		h.Set("Content-Disposition", `attachment; filename="`+fileID+extFor(contentType)+`"`)
	}
	return h
}

func extFor(t string) string {
	switch t {
	case detect.TypePNG:
		return ".png"
	case detect.TypeJPEG:
		return ".jpg"
	case detect.TypeSVG:
		return ".svg"
	case detect.TypeZIP:
		return ".zip"
	}
	return ".bin"
}

// Handler returns the routes. Only GET and HEAD are served.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /p/{id}/{variant}/{sha}", s.public)
	mux.HandleFunc("GET /f/{id}/{variant}", s.private)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { s.fail(w, http.StatusNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			s.fail(w, http.StatusMethodNotAllowed)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) fail(w http.ResponseWriter, status int) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", CSP)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, http.StatusText(status)+"\n")
}

type record struct {
	tenant, status, profile string
	out                     struct {
		Key    string `json:"key"`
		SHA256 string `json:"sha256"`
		Type   string `json:"type"`
		Size   int64  `json:"size"`
	}
}

// lookup returns a servable record or an HTTP status (404 unknown/unservable,
// 410 revoked).
func (s *Server) lookup(ctx context.Context, id, variant string) (*record, int) {
	if _, err := uuid.Parse(id); err != nil || !variantRe.MatchString(variant) {
		return nil, http.StatusNotFound
	}
	var rec record
	var outputs []byte
	err := s.db.QueryRow(ctx, `SELECT f.tenant_id, f.status::text, f.profile, v.outputs FROM files f
		JOIN verdicts v ON v.file_id = f.id AND v.tenant_id = f.tenant_id AND v.is_current WHERE f.id = $1`, id).
		Scan(&rec.tenant, &rec.status, &rec.profile, &outputs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, http.StatusNotFound
	}
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	if rec.status == "REVOKED" {
		return nil, http.StatusGone
	}
	if rec.status != "CLEAN" && rec.status != "SANITIZED" {
		return nil, http.StatusNotFound
	}
	var om map[string]json.RawMessage
	if json.Unmarshal(outputs, &om) != nil || om[variant] == nil || json.Unmarshal(om[variant], &rec.out) != nil {
		return nil, http.StatusNotFound
	}
	if !shaRe.MatchString(rec.out.SHA256) || rec.out.Size <= 0 {
		return nil, http.StatusNotFound
	}
	return &rec, 0
}

func (s *Server) public(w http.ResponseWriter, r *http.Request) {
	id, variant, sha := r.PathValue("id"), r.PathValue("variant"), r.PathValue("sha")
	rec, st := s.lookup(r.Context(), id, variant)
	if st != 0 {
		s.fail(w, st)
		return
	}
	pol := s.policies[rec.profile]
	if pol == nil || pol.Serving == nil || pol.Serving.Access != "public" || sha != rec.out.SHA256 {
		s.fail(w, http.StatusNotFound)
		return
	}
	s.send(w, r, rec, id, pol)
}

func (s *Server) private(w http.ResponseWriter, r *http.Request) {
	id, variant := r.PathValue("id"), r.PathValue("variant")
	rec, st := s.lookup(r.Context(), id, variant)
	if st != 0 {
		s.fail(w, st)
		return
	}
	pol := s.policies[rec.profile]
	if pol == nil || pol.Serving == nil || pol.Serving.Access != "private" {
		s.fail(w, http.StatusNotFound)
		return
	}
	if err := s.signer.Verify(r.URL.Query(), rec.tenant, id, variant, s.now(), MaxSignedURLTTL); err != nil {
		s.fail(w, http.StatusForbidden)
		return
	}
	if err := audit.Append(r.Context(), s.db, audit.Event{TS: s.now(), Actor: "ug-serve", Action: "content.access",
		Target: id, Details: map[string]any{"tenant_id": rec.tenant, "variant": variant}}); err != nil {
		s.log.Error("audit append failed; refusing private access", "file_id", id, "err", err)
		s.fail(w, http.StatusServiceUnavailable) // no audit record → no access
		return
	}
	s.send(w, r, rec, id, pol)
}

// send reads the object (bounded by the recorded size and the policy output cap),
// verifies its SHA-256, then writes headers and body.
func (s *Server) send(w http.ResponseWriter, r *http.Request, rec *record, id string, pol *policy.Policy) {
	if rec.out.Size > int64(pol.Sandbox.OutputMaxBytes) {
		s.fail(w, http.StatusNotFound)
		return
	}
	obj, err := s.store.Get(r.Context(), storage.BucketClean, rec.out.Key)
	if err != nil {
		s.fail(w, http.StatusServiceUnavailable)
		return
	}
	defer obj.Close()
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(obj, rec.out.Size+1))
	sum := sha256.Sum256(buf.Bytes())
	if err != nil || n != rec.out.Size || hex.EncodeToString(sum[:]) != rec.out.SHA256 {
		s.log.Error("integrity check failed; not serving", "file_id", id)
		s.fail(w, http.StatusBadGateway)
		return
	}
	for k, v := range Headers(rec.out.Type, id, pol.Serving.Access, pol.Serving.Disposition) {
		w.Header()[k] = v
	}
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}
