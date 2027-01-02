// SPDX-License-Identifier: Apache-2.0
package oidc_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/oidc"
)

type stubIdP struct {
	srv     *httptest.Server
	mu      sync.RWMutex
	privJWK jwk.Key
	jwksRaw []byte
}

func newStubIdP(t *testing.T, useTLS bool) *stubIdP {
	t.Helper()
	idp := &stubIdP{}
	idp.rotateKey(t, "key-1")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":   idp.srv.URL,
			"jwks_uri": idp.srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.RLock()
		raw := idp.jwksRaw
		idp.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write(raw)
	})

	if useTLS {
		idp.srv = httptest.NewTLSServer(mux)
	} else {
		idp.srv = httptest.NewServer(mux)
	}
	t.Cleanup(idp.srv.Close)
	return idp
}

func (s *stubIdP) rotateKey(t *testing.T, kid string) {
	t.Helper()
	rawKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	priv, err := jwk.Import(rawKey)
	if err != nil {
		t.Fatalf("create JWK: %v", err)
	}
	_ = priv.Set(jwk.KeyIDKey, kid)
	_ = priv.Set(jwk.AlgorithmKey, jwa.RS256())

	set := jwk.NewSet()
	_ = set.AddKey(priv)
	pubSet, err := jwk.PublicSetOf(set)
	if err != nil {
		t.Fatalf("public set: %v", err)
	}
	raw, err := json.Marshal(pubSet)
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}

	s.mu.Lock()
	s.privJWK = priv
	s.jwksRaw = raw
	s.mu.Unlock()
}

func (s *stubIdP) sign(t *testing.T, sub, iss string, aud []string, exp time.Time, claims map[string]any) string {
	t.Helper()
	b := jwt.NewBuilder().
		Issuer(iss).
		IssuedAt(time.Now().Add(-1 * time.Minute)).
		Expiration(exp)
	if sub != "" {
		b = b.Subject(sub)
	}
	if len(aud) > 0 {
		b = b.Audience(aud)
	}
	for k, v := range claims {
		b = b.Claim(k, v)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatalf("build jwt: %v", err)
	}

	s.mu.RLock()
	key := s.privJWK
	s.mu.RUnlock()

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key))
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return string(signed)
}

func TestValidator_ValidTokensAndClaims(t *testing.T) {
	idp := newStubIdP(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	v, err := oidc.New(ctx, oidc.Config{
		IssuerURL: idp.srv.URL,
		ClientID:  "scope-client",
		Audiences: []string{"extra-api"},
	})
	if err != nil {
		t.Fatalf("oidc.New: %v", err)
	}

	// ID token matching client_id.
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	idToken := idp.sign(t, "user-123", idp.srv.URL, []string{"scope-client"}, exp, map[string]any{
		"preferred_username": "alice",
		"groups":             []string{"admin", "human"},
	})
	claims, err := v.Validate(ctx, idToken)
	if err != nil {
		t.Fatalf("Validate id_token: %v", err)
	}
	if claims.Subject != "user-123" || claims.Username != "alice" || claims.Issuer != idp.srv.URL {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if len(claims.Groups) != 2 || claims.Groups[0] != "admin" {
		t.Fatalf("unexpected groups: %v", claims.Groups)
	}
	if !claims.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want %v", claims.ExpiresAt, exp)
	}

	// JWT access token matching additional audience.
	accessToken := idp.sign(t, "user-456", idp.srv.URL, []string{"extra-api"}, time.Now().Add(time.Hour), nil)
	claims, err = v.Validate(ctx, accessToken)
	if err != nil {
		t.Fatalf("Validate access_token: %v", err)
	}
	if claims.Subject != "user-456" || claims.Username != "user-456" {
		t.Fatalf("unexpected fallback username claims: %+v", claims)
	}
}

func TestValidator_RejectsInvalidClaimsAndSignatures(t *testing.T) {
	idp := newStubIdP(t, false)
	otherIdP := newStubIdP(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	v, err := oidc.New(ctx, oidc.Config{
		IssuerURL: idp.srv.URL,
		ClientID:  "scope-client",
	})
	if err != nil {
		t.Fatalf("oidc.New: %v", err)
	}

	cases := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"malformed", "not.a.jwt"},
		{"wrong_issuer", idp.sign(t, "u1", "https://wrong.example.com", []string{"scope-client"}, time.Now().Add(time.Hour), nil)},
		{"wrong_audience", idp.sign(t, "u1", idp.srv.URL, []string{"other-client"}, time.Now().Add(time.Hour), nil)},
		{"missing_subject", idp.sign(t, "", idp.srv.URL, []string{"scope-client"}, time.Now().Add(time.Hour), nil)},
		{"expired", idp.sign(t, "u1", idp.srv.URL, []string{"scope-client"}, time.Now().Add(-5*time.Minute), nil)},
		{"wrong_key", otherIdP.sign(t, "u1", idp.srv.URL, []string{"scope-client"}, time.Now().Add(time.Hour), nil)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Validate(ctx, tc.token)
			if !errors.Is(err, domain.ErrInvalidToken) {
				t.Fatalf("got err=%v, want domain.ErrInvalidToken", err)
			}
		})
	}
}

func TestValidator_CustomCACertAndJWKSCacheOutage(t *testing.T) {
	idp := newStubIdP(t, true)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatalf("write CA pem: %v", err)
	}

	cachePath := filepath.Join(t.TempDir(), "jwks.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Without CA cert, TLS verification fails.
	if _, err := oidc.New(ctx, oidc.Config{
		IssuerURL: idp.srv.URL,
		ClientID:  "scope-client",
	}); err == nil {
		t.Fatal("expected error without custom CA cert")
	}

	// With CA cert and cache file, startup succeeds and persists JWKS.
	v1, err := oidc.New(ctx, oidc.Config{
		IssuerURL:     idp.srv.URL,
		ClientID:      "scope-client",
		CACertPath:    caPath,
		JWKSCacheFile: cachePath,
	})
	if err != nil {
		t.Fatalf("oidc.New with CA: %v", err)
	}

	tok := idp.sign(t, "user-1", idp.srv.URL, []string{"scope-client"}, time.Now().Add(time.Hour), nil)
	if _, err := v1.Validate(ctx, tok); err != nil {
		t.Fatalf("v1.Validate: %v", err)
	}

	// Stop the IdP completely and create a fresh validator pointing at the dead URL + cache file.
	idpURL := idp.srv.URL
	idp.srv.Close()

	v2, err := oidc.New(ctx, oidc.Config{
		IssuerURL:     idpURL,
		ClientID:      "scope-client",
		CACertPath:    caPath,
		JWKSCacheFile: cachePath,
	})
	if err != nil {
		t.Fatalf("oidc.New from cache during IdP outage: %v", err)
	}
	if _, err := v2.Validate(ctx, tok); err != nil {
		t.Fatalf("v2.Validate from cached JWKS: %v", err)
	}
}

func TestValidator_KeyRotationRefreshesOnUnknownKid(t *testing.T) {
	idp := newStubIdP(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	v, err := oidc.New(ctx, oidc.Config{
		IssuerURL:       idp.srv.URL,
		ClientID:        "scope-client",
		RefreshInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("oidc.New: %v", err)
	}

	// Rotate key on the IdP after startup and sign with new kid.
	idp.rotateKey(t, "key-2")
	tok := idp.sign(t, "user-rotated", idp.srv.URL, []string{"scope-client"}, time.Now().Add(time.Hour), nil)

	claims, err := v.Validate(ctx, tok)
	if err != nil {
		t.Fatalf("Validate after key rotation: %v", err)
	}
	if claims.Subject != "user-rotated" {
		t.Fatalf("subject = %q, want user-rotated", claims.Subject)
	}
}

func TestValidator_TellsMachinesFromPeople(t *testing.T) {
	idp := newStubIdP(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := oidc.New(ctx, oidc.Config{IssuerURL: idp.srv.URL, ClientID: "scope"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, sub string
		claims    map[string]any
		want      bool
	}{
		{"person", "user-1", map[string]any{"azp": "scope", "client_id": "scope"}, false},
		{"azp", "ci", map[string]any{"azp": "ci"}, true},
		{"client_id", "ci", map[string]any{"client_id": "ci"}, true},
		{"prefixed", "client-ci", map[string]any{"client_id": "ci"}, true},
		{"audience", "scope", nil, true},
	} {
		tok := idp.sign(t, tc.sub, idp.srv.URL, []string{"scope"}, time.Now().Add(time.Hour), tc.claims)
		if got, err := v.Validate(ctx, tok); err != nil || got.Machine != tc.want {
			t.Errorf("%s: Machine = %v, %v; want %v", tc.name, got.Machine, err, tc.want)
		}
	}
}

// passport serves a JWKS with an RSA and an Ed25519 key at /v1/jwks, and fails
// the test if anything else is requested, such as OIDC discovery.
type passport struct {
	url    string
	keys   map[jwa.SignatureAlgorithm]jwk.Key
	broken atomic.Bool
}

const (
	passportIssuer = "https://passport.example"
	fortAudience   = "https://fort.example"
)

func newPassport(t *testing.T) *passport {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &passport{keys: map[jwa.SignatureAlgorithm]jwk.Key{}}
	set := jwk.NewSet()
	for alg, raw := range map[jwa.SignatureAlgorithm]any{jwa.RS256(): rsaKey, jwa.EdDSA(): edKey} {
		key, err := jwk.Import(raw)
		if err != nil {
			t.Fatal(err)
		}
		_ = key.Set(jwk.KeyIDKey, "key-"+alg.String())
		_ = key.Set(jwk.AlgorithmKey, alg)
		_ = set.AddKey(key)
		p.keys[alg] = key
	}
	public, err := jwk.PublicSetOf(set)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/v1/jwks":
			t.Errorf("unexpected request for %s", r.URL.Path)
			http.NotFound(w, r)
		case p.broken.Load():
			http.Error(w, "broken", http.StatusInternalServerError)
		default:
			_ = json.NewEncoder(w).Encode(public)
		}
	}))
	t.Cleanup(srv.Close)
	p.url = srv.URL
	return p
}

func (p *passport) sign(t *testing.T, alg jwa.SignatureAlgorithm, sub, iss string, exp time.Time, aud ...string) string {
	t.Helper()
	tok := jwt.New()
	_ = tok.Set(jwt.IssuerKey, iss)
	_ = tok.Set(jwt.ExpirationKey, exp)
	if sub != "" {
		_ = tok.Set(jwt.SubjectKey, sub)
	}
	if len(aud) > 0 {
		_ = tok.Set(jwt.AudienceKey, aud)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(alg, p.keys[alg]))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func TestValidator_DirectJWKSURLAudienceOnly(t *testing.T) {
	p, other := newPassport(t), newPassport(t)
	v, err := oidc.New(t.Context(), oidc.Config{
		IssuerURL: passportIssuer,
		JWKSURL:   " " + p.url + "/v1/jwks ",
		ClientID:  " ",
		Audiences: []string{"", fortAudience},
	})
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	for _, alg := range []jwa.SignatureAlgorithm{jwa.RS256(), jwa.EdDSA()} {
		for name, tc := range map[string]struct {
			token string
			ok    bool
		}{
			"valid":              {p.sign(t, alg, "u1", passportIssuer, later, fortAudience), true},
			"one of audiences":   {p.sign(t, alg, "u1", passportIssuer, later, "x", fortAudience), true},
			"expired, in skew":   {p.sign(t, alg, "u1", passportIssuer, time.Now().Add(-5*time.Second), fortAudience), true},
			"expired":            {p.sign(t, alg, "u1", passportIssuer, time.Now().Add(-time.Minute), fortAudience), false},
			"wrong issuer":       {p.sign(t, alg, "u1", passportIssuer+"/", later, fortAudience), false},
			"JWKS host as iss":   {p.sign(t, alg, "u1", p.url, later, fortAudience), false},
			"no subject":         {p.sign(t, alg, "", passportIssuer, later, fortAudience), false},
			"wrong audience":     {p.sign(t, alg, "u1", passportIssuer, later, "https://other.example"), false},
			"no audience":        {p.sign(t, alg, "u1", passportIssuer, later), false},
			"empty audience":     {p.sign(t, alg, "u1", passportIssuer, later, ""), false},
			"key of another IdP": {other.sign(t, alg, "u1", passportIssuer, later, fortAudience), false},
		} {
			claims, err := v.Validate(t.Context(), tc.token)
			if tc.ok && (err != nil || claims.Subject != "u1") {
				t.Errorf("%s, %s: %+v, %v; want u1", alg, name, claims, err)
			}
			if !tc.ok && !errors.Is(err, domain.ErrInvalidToken) {
				t.Errorf("%s, %s: error %v, want ErrInvalidToken", alg, name, err)
			}
		}
	}
}

// The handler of newPassport fails the test on a request for OIDC discovery.
func TestValidator_DirectJWKSURLHasNoFallback(t *testing.T) {
	p := newPassport(t)
	cfg := oidc.Config{
		IssuerURL:     p.url,
		JWKSURL:       p.url + "/v1/jwks",
		Audiences:     []string{fortAudience},
		JWKSCacheFile: filepath.Join(t.TempDir(), "jwks.json"),
	}
	p.broken.Store(true)
	if _, err := oidc.New(t.Context(), cfg); err == nil {
		t.Fatal("started without a JWKS")
	}

	p.broken.Store(false)
	if _, err := oidc.New(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	// The cache file still covers an outage.
	p.broken.Store(true)
	v, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("start from the cache: %v", err)
	}
	if _, err := v.Validate(t.Context(), p.sign(t, jwa.EdDSA(), "u1", p.url, time.Now().Add(time.Hour), fortAudience)); err != nil {
		t.Errorf("Validate with cached keys: %v", err)
	}
	// An unknown key forces a refresh, which fails.
	if _, err := v.Validate(t.Context(), newPassport(t).sign(t, jwa.EdDSA(), "u1", p.url, time.Now().Add(time.Hour), fortAudience)); !errors.Is(err, domain.ErrInvalidToken) {
		t.Errorf("unknown key: %v, want ErrInvalidToken", err)
	}
}

// memoryCache is a JWKSCache whose every use fails with err, if set.
type memoryCache struct {
	stored map[string][]byte
	err    error
}

func (c *memoryCache) GetJWKS(_ context.Context, key string) ([]byte, error) {
	if c.err != nil {
		return nil, c.err
	}
	if jwks, ok := c.stored[key]; ok {
		return jwks, nil
	}
	return nil, domain.ErrNotFound
}

func (c *memoryCache) PutJWKS(_ context.Context, key string, jwks []byte) error {
	if c.err == nil {
		c.stored[key] = jwks
	}
	return c.err
}

func TestValidator_JWKSCache(t *testing.T) {
	p, cache := newPassport(t), &memoryCache{stored: map[string][]byte{}}
	// The URL has a password, which must not get into the cache.
	jwksURL := strings.Replace(p.url, "://", "://u:s3cr3t@", 1) + "/v1/jwks"
	cfg := oidc.Config{IssuerURL: p.url, JWKSURL: jwksURL, Audiences: []string{fortAudience}, JWKSCache: cache}
	start := func(cfg oidc.Config) error {
		t.Helper()
		v, err := oidc.New(t.Context(), cfg)
		if err != nil {
			return err
		}
		_, err = v.Validate(t.Context(), p.sign(t, jwa.EdDSA(), "u1", p.url, time.Now().Add(time.Hour), fortAudience))
		return err
	}

	// A cache that fails does no harm while the issuer answers.
	cache.err = errors.New("database is down")
	if err := start(cfg); err != nil {
		t.Errorf("with a failing cache: %v", err)
	}
	p.broken.Store(true)
	if err := start(cfg); err == nil || !strings.Contains(err.Error(), "database is down") {
		t.Errorf("with neither issuer nor cache: %v", err)
	}
	cache.err = nil
	if err := start(cfg); err == nil || !strings.Contains(err.Error(), "initial JWKS fetch failed") {
		t.Errorf("with an empty cache: %v", err)
	}

	p.broken.Store(false)
	if err := start(cfg); err != nil {
		t.Fatal(err)
	}
	if len(cache.stored) != 1 {
		t.Fatalf("%d entries in the cache, want 1", len(cache.stored))
	}
	for key := range cache.stored {
		if strings.Contains(key, "s3cr3t") {
			t.Errorf("the key %q has the password", key)
		}
	}

	p.broken.Store(true)
	if err := start(cfg); err != nil {
		t.Errorf("from the cache: %v", err)
	}
	// A missing file, as before the first fetch, doesn't hide the other cache.
	cfg.JWKSCacheFile = filepath.Join(t.TempDir(), "jwks.json")
	if err := start(cfg); err != nil {
		t.Errorf("from the cache, without the file: %v", err)
	}
	cfg.JWKSURL = p.url + "/v1/jwks?other=1"
	if err := start(cfg); err == nil {
		t.Error("used the keys of another JWKS URL")
	}
}

func TestNew_RefusesBadConfig(t *testing.T) {
	p := newPassport(t)
	jwks := p.url + "/v1/jwks"
	for name, tc := range map[string]struct {
		jwksURL, clientID string
		audiences         []string
		want              string
	}{
		"other scheme":    {"ftp://id.example/jwks", "pylon", nil, "--oidc-jwks-url"},
		"file":            {"file:///etc/jwks.json", "pylon", nil, "--oidc-jwks-url"},
		"no scheme":       {"id.example/v1/jwks", "pylon", nil, "--oidc-jwks-url"},
		"no host":         {"https:///v1/jwks", "pylon", nil, "--oidc-jwks-url"},
		"only a port":     {"https://:8443/v1/jwks", "pylon", nil, "--oidc-jwks-url"},
		"malformed":       {"https://id.example:port/jwks", "pylon", nil, "--oidc-jwks-url"},
		"no audience":     {jwks, "", nil, "at least one OIDC audience"},
		"blank audiences": {jwks, " ", []string{"", "\t "}, "at least one OIDC audience"},
	} {
		_, err := oidc.New(t.Context(), oidc.Config{
			IssuerURL: passportIssuer, JWKSURL: tc.jwksURL, ClientID: tc.clientID, Audiences: tc.audiences,
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want %q", name, err, tc.want)
		}
	}
}
