// Package auth implements API keys, scopes and tenant context (spec §8.1).
//
// Keys look like ug_live_<8-char prefix>_<43-char base62 secret> (32 random bytes).
// Only the prefix and SHA-256 of the full key are stored; high-entropy keys make a
// fast hash acceptable. Comparison is constant-time, and unknown prefixes still
// perform a comparison so response timing does not reveal which prefixes exist.
//
// Handles untrusted input: yes (the Authorization header). It is length- and
// charset-checked before any database lookup.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Scopes (spec §8.1).
const (
	ScopeFilesWrite = "files:write"
	ScopeFilesRead  = "files:read"
	ScopeIngestRead = "ingest:read"
	ScopeAdmin      = "admin"
)

// AllScopes is the set of valid scopes.
var AllScopes = []string{ScopeFilesWrite, ScopeFilesRead, ScopeIngestRead, ScopeAdmin}

var keyRe = regexp.MustCompile(`^ug_live_([A-Za-z0-9]{8})_[A-Za-z0-9]{43}$`)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Principal is an authenticated API key.
type Principal struct {
	KeyID    string
	TenantID string
	Scopes   []string
}

// Has reports whether the principal holds scope s.
func (p Principal) Has(s string) bool { return slices.Contains(p.Scopes, s) }

// ErrUnauthorized is returned for any missing, malformed, unknown or revoked key.
var ErrUnauthorized = errors.New("unauthorized")

func randBase62(n int) (string, error) {
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(62))
		if err != nil {
			return "", err
		}
		b[i] = base62[k.Int64()]
	}
	return string(b), nil
}

func secretBase62() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	s := new(big.Int).SetBytes(raw[:]).Text(62)
	return strings.Repeat("0", 43-len(s)) + s, nil // 62^43 > 2^256
}

// Create issues a new key for tenant with scopes and returns the plaintext key,
// which is shown once and never stored.
func Create(ctx context.Context, db *pgxpool.Pool, tenantID string, scopes []string) (string, error) {
	for _, s := range scopes {
		if !slices.Contains(AllScopes, s) {
			return "", fmt.Errorf("unknown scope %q", s)
		}
	}
	if len(scopes) == 0 {
		return "", errors.New("at least one scope is required")
	}
	prefix, err := randBase62(8)
	if err != nil {
		return "", err
	}
	secret, err := secretBase62()
	if err != nil {
		return "", err
	}
	key := "ug_live_" + prefix + "_" + secret
	h := sha256.Sum256([]byte(key))
	_, err = db.Exec(ctx, `INSERT INTO api_keys (id, tenant_id, prefix, key_hash, scopes) VALUES ($1,$2,$3,$4,$5)`,
		uuid.New(), tenantID, prefix, h[:], scopes)
	if err != nil {
		return "", fmt.Errorf("store key: %w", err)
	}
	return key, nil
}

var dummyHash = sha256.Sum256([]byte("ug-auth-dummy"))

// Authenticate resolves an "Authorization: Bearer <key>" header value.
func Authenticate(ctx context.Context, db *pgxpool.Pool, header string) (Principal, error) {
	key, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || len(key) > 128 {
		return Principal{}, ErrUnauthorized
	}
	m := keyRe.FindStringSubmatch(key)
	if m == nil {
		return Principal{}, ErrUnauthorized
	}
	var (
		p       Principal
		id      uuid.UUID
		stored  []byte
		revoked bool
	)
	err := db.QueryRow(ctx, `SELECT id, tenant_id, key_hash, scopes, revoked_at IS NOT NULL FROM api_keys WHERE prefix=$1`,
		m[1]).Scan(&id, &p.TenantID, &stored, &p.Scopes, &revoked)
	got := sha256.Sum256([]byte(key))
	if errors.Is(err, pgx.ErrNoRows) {
		subtle.ConstantTimeCompare(got[:], dummyHash[:])
		return Principal{}, ErrUnauthorized
	}
	if err != nil {
		return Principal{}, fmt.Errorf("auth lookup: %w", err)
	}
	if subtle.ConstantTimeCompare(got[:], stored) != 1 || revoked {
		return Principal{}, ErrUnauthorized
	}
	p.KeyID = id.String()
	return p, nil
}
