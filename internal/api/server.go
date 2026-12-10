// Package api implements ug-api (spec §8.1, §10): API-key auth with scopes, per-key
// and per-tenant rate limits, idempotency, streaming multipart sync uploads, presigned
// POST issuance, status queries and signed content URLs.
//
// Handles untrusted input: YES (HTTP requests, multipart bodies, metadata). Bodies
// are streamed with byte caps; multipart is parsed with the streaming reader under
// part/header caps; filenames and declared types are recorded for audit only and
// never influence detection, keys or headers.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/ampere207/uploadguard/internal/auth"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/queue"
	"github.com/ampere207/uploadguard/internal/ratelimit"
	"github.com/ampere207/uploadguard/internal/serve"
	"github.com/ampere207/uploadguard/internal/storage"
)

// Multipart and body limits (spec §8.1).
const (
	MaxParts           = 4
	MaxPartHeaderBytes = 8 << 10
	MultipartOverhead  = 64 << 10
	MaxFieldBytes      = 64
	MaxJSONBody        = 4 << 10
	PresignTTL         = 5 * time.Minute
)

// Config for the API server.
type Config struct {
	PolicyDir      string
	TempDir        string        // private directory for streaming uploads (0700)
	ContentBaseURL string        // e.g. http://ugcontent.test:8081 (separate site)
	S3HealthURL    string        // e.g. http://127.0.0.1:59000/minio/health/live
	SyncWait       time.Duration // spec §7.3 default 5s
	KeyRPM         int64         // requests/min per API key
	TenantRPM      int64         // requests/min per tenant
	TenantBPM      int64         // upload bytes/min per tenant
}

// Server is the ug-api HTTP handler.
type Server struct {
	cfg      Config
	db       *pgxpool.Pool
	rdb      *redis.Client
	store    *storage.Client // API principal: may only write ug-quarantine
	rl       *ratelimit.Limiter
	signer   *serve.Signer
	log      *slog.Logger
	policies map[string]*policy.Policy
}

// New loads every profile policy in cfg.PolicyDir and returns the server.
func New(cfg Config, db *pgxpool.Pool, rdb *redis.Client, store *storage.Client, signer *serve.Signer, log *slog.Logger) (*Server, error) {
	if cfg.SyncWait <= 0 || cfg.KeyRPM <= 0 || cfg.TenantRPM <= 0 || cfg.TenantBPM <= 0 || cfg.ContentBaseURL == "" {
		return nil, errors.New("api: incomplete config")
	}
	if err := os.MkdirAll(cfg.TempDir, 0o700); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, db: db, rdb: rdb, store: store, rl: ratelimit.New(rdb), signer: signer, log: log,
		policies: map[string]*policy.Policy{}}
	files, err := filepath.Glob(filepath.Join(cfg.PolicyDir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		p, err := policy.LoadProfile(f)
		if err != nil {
			return nil, err
		}
		if strings.TrimSuffix(filepath.Base(f), ".yaml") != p.Profile {
			return nil, errors.New("api: policy file name must match its profile")
		}
		s.policies[p.Profile] = p
	}
	if len(s.policies) == 0 {
		return nil, errors.New("api: no policies loaded")
	}
	return s, nil
}

// Handler returns the public API routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/files", s.authed(auth.ScopeFilesWrite, s.upload))
	mux.Handle("POST /v1/files/presign", s.authed(auth.ScopeFilesWrite, s.presign))
	mux.Handle("GET /v1/files/{id}", s.authed(auth.ScopeFilesRead, s.getFile))
	mux.Handle("GET /v1/files/{id}/content-url", s.authed(auth.ScopeFilesRead, s.contentURL))
	mux.Handle("GET /v1/files/{id}/ingest", s.authed(auth.ScopeIngestRead, s.ingestEnvelope))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "no such endpoint")
	})
	return s.recoverer(mux)
}

// OpsHandler returns /healthz and /readyz (bind to an internal address only).
func (s *Server) OpsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", s.readyz)
	return mux
}

// HTTPServer applies the spec §8.1 timeouts and header cap.
func HTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
}

type ctxKey struct{}

func principal(r *http.Request) auth.Principal { return r.Context().Value(ctxKey{}).(auth.Principal) }

// authed authenticates, checks the scope, and applies per-key and per-tenant
// request rate limits (Redis failure → 503, fail closed).
func (s *Server) authed(scope string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := auth.Authenticate(r.Context(), s.db, r.Header.Get("Authorization"))
		if err != nil {
			if !errors.Is(err, auth.ErrUnauthorized) {
				s.log.Error("auth backend", "err", err)
				writeErr(w, http.StatusServiceUnavailable, "unavailable", "try again later")
				return
			}
			writeErr(w, http.StatusUnauthorized, "unauthorized", "missing or invalid API key")
			return
		}
		if !p.Has(scope) {
			writeErr(w, http.StatusForbidden, "forbidden", "API key lacks scope "+scope)
			return
		}
		for _, b := range []struct {
			key string
			rpm int64
		}{{"req:key:" + p.KeyID, s.cfg.KeyRPM}, {"req:tenant:" + p.TenantID, s.cfg.TenantRPM}} {
			ok, wait, err := s.rl.Allow(r.Context(), b.key, b.rpm, 1)
			if err != nil {
				writeErr(w, http.StatusServiceUnavailable, "unavailable", "rate limiter unavailable")
				return
			}
			if !ok {
				w.Header().Set("Retry-After", retryAfter(wait))
				writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func retryAfter(d time.Duration) string {
	sec := int(d.Seconds()) + 1
	return strconv.Itoa(sec)
}

func (s *Server) recoverer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("handler panic", "path", r.URL.Path)
				writeErr(w, http.StatusInternalServerError, "internal", "internal error")
			}
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	var e apiError
	e.Error.Code, e.Error.Message = code, msg
	writeJSON(w, status, e)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	checks := map[string]bool{}
	checks["database"] = s.db.Ping(ctx) == nil
	checks["redis"] = s.rdb.Ping(ctx).Err() == nil
	var st struct {
		OK bool `json:"ok"`
	}
	if b, err := s.rdb.Get(ctx, queue.SelfTestKey).Bytes(); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	checks["sandbox_selftest"] = st.OK
	if s.cfg.S3HealthURL != "" {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.S3HealthURL, nil)
		resp, err := http.DefaultClient.Do(req)
		checks["storage"] = err == nil && resp.StatusCode == http.StatusOK
		if resp != nil {
			resp.Body.Close()
		}
	}
	status := http.StatusOK
	for _, ok := range checks {
		if !ok {
			status = http.StatusServiceUnavailable
		}
	}
	writeJSON(w, status, checks)
}
