package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ampere207/uploadguard/internal/storage"
)

// MaxEnvelopeBytes bounds an envelope read back from storage.
const MaxEnvelopeBytes = 64 << 20

// ingestEnvelope returns the Ingest Envelope (spec §10.5), tenant-scoped. Files held
// for review are not released (409 review_required). The object's SHA-256 is checked
// against the recorded value before it is returned.
func (s *Server) ingestEnvelope(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	var status string
	var outputs []byte
	err := s.db.QueryRow(r.Context(), `SELECT f.status::text, v.outputs FROM files f
		JOIN verdicts v ON v.file_id = f.id AND v.tenant_id = f.tenant_id AND v.is_current
		WHERE f.id = $1 AND f.tenant_id = $2`, id, p.TenantID).Scan(&status, &outputs)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "try again later")
		return
	}
	var om map[string]outputMeta
	env, ok := outputMeta{}, false
	if json.Unmarshal(outputs, &om) == nil {
		env, ok = om["envelope"]
	}
	switch {
	case status == "REVIEW":
		writeErr(w, http.StatusConflict, "review_required", "file is held for review")
		return
	case (status != "CLEAN" && status != "SANITIZED") || !ok:
		writeErr(w, http.StatusConflict, "no_envelope", "file has no ingest envelope")
		return
	}
	if want, err := storage.Key(p.TenantID, id, "envelope"); err != nil || env.Key != want || env.Size <= 0 || env.Size > MaxEnvelopeBytes {
		writeErr(w, http.StatusConflict, "no_envelope", "file has no ingest envelope")
		return
	}
	obj, err := s.store.Get(r.Context(), storage.BucketClean, env.Key)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "try again later")
		return
	}
	defer obj.Close()
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(obj, env.Size+1))
	sum := sha256.Sum256(buf.Bytes())
	if err != nil || n != env.Size || hex.EncodeToString(sum[:]) != env.SHA256 {
		s.log.Error("envelope integrity check failed", "file_id", id, "tenant_id", p.TenantID)
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "envelope unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
