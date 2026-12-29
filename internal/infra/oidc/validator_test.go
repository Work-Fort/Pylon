// SPDX-License-Identifier: Apache-2.0
package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"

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
	priv, err := jwk.FromRaw(rawKey)
	if err != nil {
		t.Fatalf("create JWK: %v", err)
	}
	_ = priv.Set(jwk.KeyIDKey, kid)
	_ = priv.Set(jwk.AlgorithmKey, jwa.RS256)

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

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, key))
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
