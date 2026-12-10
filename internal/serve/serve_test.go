package serve

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ampere207/uploadguard/internal/detect"
)

func TestHeaders(t *testing.T) {
	const id = "01a25be2-6b1e-7f2e-a3e7-3f19fcb60cee"
	cases := []struct {
		name, ctype, access, disp string
		want                      map[string]string
		absent                    []string
	}{
		{"public inline image", detect.TypeJPEG, "public", "inline", map[string]string{
			"Content-Type": "image/jpeg", "Content-Disposition": "inline",
			"Cross-Origin-Resource-Policy": "cross-origin", "Cache-Control": "public, max-age=31536000, immutable",
		}, []string{"X-Frame-Options"}},
		{"private document image", detect.TypePNG, "private", "attachment", map[string]string{
			"Content-Disposition":          `attachment; filename="` + id + `.png"`,
			"Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "private, no-store",
		}, []string{"X-Frame-Options"}},
		{"sanitized svg is never inline", detect.TypeSVG, "public", "inline", map[string]string{
			"Content-Type": "image/svg+xml", "Content-Disposition": `attachment; filename="` + id + `.svg"`,
			"X-Frame-Options": "DENY",
		}, nil},
		{"archive", detect.TypeZIP, "private", "attachment", map[string]string{
			"Content-Disposition": `attachment; filename="` + id + `.zip"`, "X-Frame-Options": "DENY",
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := Headers(c.ctype, id, c.access, c.disp)
			always := map[string]string{
				"X-Content-Type-Options": "nosniff", "Content-Security-Policy": CSP, "Referrer-Policy": "no-referrer",
			}
			for _, m := range []map[string]string{always, c.want} {
				for k, v := range m {
					if got := h.Get(k); got != v {
						t.Errorf("%s = %q, want %q", k, got, v)
					}
				}
			}
			for _, k := range c.absent {
				if h.Get(k) != "" {
					t.Errorf("%s must be absent", k)
				}
			}
		})
	}
	if !strings.HasSuffix(CSP, "; sandbox") {
		t.Fatal("CSP must include sandbox")
	}
}

func signer(t *testing.T) *Signer {
	t.Helper()
	k1 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	k2 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	s, err := ParseKeys("new1:" + k1 + ",old1:" + k2)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignedURLs(t *testing.T) {
	s := signer(t)
	now := time.Unix(1_800_000_000, 0)
	q, _ := url.ParseQuery(s.SignedQuery("t_a", "f1", "original", now.Add(120*time.Second)))
	tamper := func(k, v string) url.Values {
		c := url.Values{}
		for kk, vv := range q {
			c[kk] = append([]string(nil), vv...)
		}
		c.Set(k, v)
		return c
	}
	cases := []struct {
		name                  string
		q                     url.Values
		tenant, file, variant string
		at                    time.Time
		want                  error
	}{
		{"valid", q, "t_a", "f1", "original", now, nil},
		{"expired replay", q, "t_a", "f1", "original", now.Add(121 * time.Second), ErrExpired},
		{"other tenant", q, "t_b", "f1", "original", now, ErrBadSignature},
		{"other file", q, "t_a", "f2", "original", now, ErrBadSignature},
		{"other variant", q, "t_a", "f1", "w512", now, ErrBadSignature},
		{"extended exp", tamper("exp", "1900000000"), "t_a", "f1", "original", now, ErrBadSignature},
		{"flipped sig", tamper("sig", strings.Repeat("0", 64)), "t_a", "f1", "original", now, ErrBadSignature},
		{"unknown kid", tamper("kid", "zzz"), "t_a", "f1", "original", now, ErrBadSignature},
		{"missing sig", url.Values{"exp": q["exp"], "kid": q["kid"]}, "t_a", "f1", "original", now, ErrBadSignature},
		{"duplicate sig", url.Values{"exp": q["exp"], "kid": q["kid"], "sig": {q.Get("sig"), q.Get("sig")}}, "t_a", "f1", "original", now, ErrBadSignature},
	}
	for _, c := range cases {
		if err := s.Verify(c.q, c.tenant, c.file, c.variant, c.at, MaxSignedURLTTL); err != c.want {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	// A validly signed but far-future exp (leaked key) is refused.
	far, _ := url.ParseQuery(s.SignedQuery("t_a", "f1", "original", now.Add(24*time.Hour)))
	if err := s.Verify(far, "t_a", "f1", "original", now, MaxSignedURLTTL); err != ErrExpired {
		t.Errorf("far-future exp: got %v", err)
	}
	// Rotation: a URL signed with the old key still verifies while that key is listed.
	old := &Signer{active: "old1", keys: s.keys}
	oq, _ := url.ParseQuery(old.SignedQuery("t_a", "f1", "original", now.Add(60*time.Second)))
	if err := s.Verify(oq, "t_a", "f1", "original", now, MaxSignedURLTTL); err != nil {
		t.Errorf("old kid: %v", err)
	}
}

func TestParseKeys(t *testing.T) {
	for _, bad := range []string{"", "nokid", "k1:short", "K1:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"k1:" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + ",k1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		if _, err := ParseKeys(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

var _ = http.StatusOK
