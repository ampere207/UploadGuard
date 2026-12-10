package serve

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Signer issues and verifies HMAC-signed private content URLs (spec §8.10). Keys are
// identified by kid so they can be rotated: the first key signs, all keys verify.
type Signer struct {
	active string
	keys   map[string][]byte
}

var kidRe = regexp.MustCompile(`^[a-z0-9]{1,16}$`)

// ParseKeys parses "kid1:base64key,kid2:base64key" (each key ≥ 32 bytes).
func ParseKeys(s string) (*Signer, error) {
	sg := &Signer{keys: map[string][]byte{}}
	for _, part := range strings.Split(s, ",") {
		kid, b64, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok || !kidRe.MatchString(kid) {
			return nil, errors.New("signing keys: expected kid:base64key")
		}
		k, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(k) < 32 {
			return nil, errors.New("signing keys: key must be base64 and at least 32 bytes")
		}
		if _, dup := sg.keys[kid]; dup {
			return nil, errors.New("signing keys: duplicate kid")
		}
		if sg.active == "" {
			sg.active = kid
		}
		sg.keys[kid] = k
	}
	return sg, nil
}

func mac(key []byte, tenant, fileID, variant string, exp int64) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "ug-url-v1\n%s\n%s\n%s\n%d", tenant, fileID, variant, exp)
	return hex.EncodeToString(m.Sum(nil))
}

// SignedQuery returns the query string (exp, kid, sig) for a private URL. The tenant
// is bound into the MAC but not into the URL; ug-serve recovers it from the file.
func (s *Signer) SignedQuery(tenant, fileID, variant string, exp time.Time) string {
	e := exp.Unix()
	v := url.Values{}
	v.Set("exp", strconv.FormatInt(e, 10))
	v.Set("kid", s.active)
	v.Set("sig", mac(s.keys[s.active], tenant, fileID, variant, e))
	return v.Encode()
}

// Errors from Verify.
var (
	ErrBadSignature = errors.New("bad signature")
	ErrExpired      = errors.New("expired")
)

// Verify checks a private URL's query against now. maxTTL bounds how far in the future
// exp may be (a leaked signing key cannot mint long-lived URLs unnoticed).
func (s *Signer) Verify(q url.Values, tenant, fileID, variant string, now time.Time, maxTTL time.Duration) error {
	if len(q["exp"]) != 1 || len(q["kid"]) != 1 || len(q["sig"]) != 1 {
		return ErrBadSignature
	}
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	key, ok := s.keys[q.Get("kid")]
	sig, herr := hex.DecodeString(q.Get("sig"))
	if err != nil || !ok || herr != nil {
		return ErrBadSignature
	}
	want, _ := hex.DecodeString(mac(key, tenant, fileID, variant, exp))
	if !hmac.Equal(sig, want) {
		return ErrBadSignature
	}
	if now.Unix() > exp || time.Unix(exp, 0).After(now.Add(maxTTL+30*time.Second)) {
		return ErrExpired
	}
	return nil
}
