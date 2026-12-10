package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ampere207/uploadguard/internal/storage"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// verdictView is the §10.1 verdict object.
type verdictView struct {
	Verdict       string                `json:"verdict"`
	Reasons       []string              `json:"reasons"`
	Removed       []verdict.RemovedItem `json:"removed"`
	DetectedType  string                `json:"detected_type,omitempty"`
	OutputType    string                `json:"output_type,omitempty"`
	PolicyVersion int                   `json:"policy_version"`
}

// fileView is the §10.1/§10.3 response.
type fileView struct {
	FileID  string            `json:"file_id"`
	Status  string            `json:"status"`
	Verdict *verdictView      `json:"verdict,omitempty"`
	Outputs map[string]string `json:"outputs,omitempty"`
}

type outputMeta struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256"`
	Type   string `json:"type"`
	Size   int64  `json:"size"`
}

var errNotFound = errors.New("not found")

// loadView reads a file and its current verdict, scoped by tenant.
func (s *Server) loadView(ctx context.Context, tenant, fileID string) (*fileView, error) {
	v := &fileView{FileID: fileID}
	var (
		detected, verdictS, outType *string
		reasons                     []string
		removed, outputs            []byte
		pv                          *int
	)
	err := s.db.QueryRow(ctx, `SELECT f.status::text, f.detected_type, v.verdict, v.reasons, v.removed, v.output_type, v.policy_version, v.outputs
		FROM files f LEFT JOIN verdicts v ON v.file_id = f.id AND v.tenant_id = f.tenant_id AND v.is_current
		WHERE f.id = $1 AND f.tenant_id = $2`, fileID, tenant).
		Scan(&v.Status, &detected, &verdictS, &reasons, &removed, &outType, &pv, &outputs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	if verdictS != nil {
		vv := &verdictView{Verdict: *verdictS, Reasons: reasons, Removed: []verdict.RemovedItem{}}
		_ = json.Unmarshal(removed, &vv.Removed)
		if detected != nil {
			vv.DetectedType = *detected
		}
		if outType != nil {
			vv.OutputType = *outType
		}
		if pv != nil {
			vv.PolicyVersion = *pv
		}
		if vv.Reasons == nil {
			vv.Reasons = []string{}
		}
		v.Verdict = vv
		var om map[string]outputMeta
		if json.Unmarshal(outputs, &om) == nil && len(om) > 0 {
			v.Outputs = map[string]string{}
			for variant, m := range om {
				v.Outputs[variant] = m.Key
			}
		}
	}
	return v, nil
}

func (s *Server) getFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	v, err := s.loadView(r.Context(), principal(r).TenantID, id)
	if errors.Is(err, errNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "file not found") // same answer for other tenants' files
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "try again later")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

var variantRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// contentURL issues a URL on the separate content site (spec §10.4): content-addressed
// for public profiles, HMAC-signed with a short TTL for private ones.
func (s *Server) contentURL(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id, variant := r.PathValue("id"), r.URL.Query().Get("variant")
	if variant == "" {
		variant = "original"
	}
	if _, err := uuid.Parse(id); err != nil || !variantRe.MatchString(variant) {
		writeErr(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	var status, profile string
	var outputs []byte
	err := s.db.QueryRow(r.Context(), `SELECT f.status::text, f.profile, v.outputs FROM files f
		JOIN verdicts v ON v.file_id = f.id AND v.tenant_id = f.tenant_id AND v.is_current
		WHERE f.id = $1 AND f.tenant_id = $2`, id, p.TenantID).Scan(&status, &profile, &outputs)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "try again later")
		return
	}
	var om map[string]outputMeta
	m, ok := outputMeta{}, false
	if json.Unmarshal(outputs, &om) == nil {
		m, ok = om[variant]
	}
	pol := s.policies[profile]
	if (status != "CLEAN" && status != "SANITIZED") || !ok || pol == nil || pol.Serving == nil {
		writeErr(w, http.StatusConflict, "not_servable", "file has no servable output")
		return
	}
	base := s.cfg.ContentBaseURL
	switch pol.Serving.Access {
	case "public":
		writeJSON(w, http.StatusOK, map[string]any{"url": base + "/p/" + id + "/" + variant + "/" + m.SHA256})
	case "private":
		exp := time.Now().Add(time.Duration(pol.Serving.URLTTLSeconds) * time.Second).UTC()
		writeJSON(w, http.StatusOK, map[string]any{
			"url":        base + "/f/" + id + "/" + variant + "?" + s.signer.SignedQuery(p.TenantID, id, variant, exp),
			"expires_at": exp.Format(time.RFC3339),
		})
	default:
		writeErr(w, http.StatusConflict, "not_servable", "profile is not served")
	}
}

// presign implements spec §10.2 / §7.3 flow B.
func (s *Server) presign(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req struct {
		Profile      string `json:"profile"`
		ExpectedSize int64  `json:"expected_size"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, MaxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	pol, ok := s.policies[req.Profile]
	if !profileRe.MatchString(req.Profile) || !ok {
		writeErr(w, http.StatusBadRequest, "unknown_profile", "unknown profile")
		return
	}
	maxB := int64(pol.MaxInputBytes)
	if req.ExpectedSize < 1 || req.ExpectedSize > maxB {
		writeErr(w, http.StatusRequestEntityTooLarge, string(verdict.SizeExceeded), "expected_size out of range")
		return
	}
	fileID, err := uuid.NewV7()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	key, _ := storage.Key(p.TenantID, fileID.String(), "original")
	exp := time.Now().Add(PresignTTL).UTC()
	if _, err := s.db.Exec(r.Context(), `INSERT INTO files (id, tenant_id, profile, status, input_size, quarantine_key)
		VALUES ($1,$2,$3,'AWAITING_UPLOAD',$4,$5)`, fileID, p.TenantID, req.Profile, req.ExpectedSize, key); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "try again later")
		return
	}
	u, fields, err := s.store.PresignPost(r.Context(), storage.BucketQuarantine, key, maxB, exp)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "try again later")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file_id": fileID.String(), "expires_at": exp.Format(time.RFC3339),
		"upload": map[string]any{"url": u, "fields": fields},
	})
}
