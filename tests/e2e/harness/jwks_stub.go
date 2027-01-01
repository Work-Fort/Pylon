// SPDX-License-Identifier: Apache-2.0
package harness

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const defaultClientID = "test-scope-client"

// OIDCStub is a lightweight in-process OIDC issuer serving discovery and JWKS.
type OIDCStub struct {
	addr    string
	srv     *http.Server
	privJWK jwk.Key
}

// StartOIDCStub starts an OIDC stub server serving:
//   - GET /.well-known/openid-configuration
//   - GET /jwks
func StartOIDCStub() *OIDCStub {
	rawKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("oidc_stub: generate RSA key: %v", err))
	}

	privJWK, err := jwk.Import(rawKey)
	if err != nil {
		panic(fmt.Sprintf("oidc_stub: create JWK from private key: %v", err))
	}
	_ = privJWK.Set(jwk.KeyIDKey, "test-key-1")
	_ = privJWK.Set(jwk.AlgorithmKey, jwa.RS256())

	privSet := jwk.NewSet()
	_ = privSet.AddKey(privJWK)

	pubSet, err := jwk.PublicSetOf(privSet)
	if err != nil {
		panic(fmt.Sprintf("oidc_stub: derive public key set: %v", err))
	}

	jwksBytes, err := json.Marshal(pubSet)
	if err != nil {
		panic(fmt.Sprintf("oidc_stub: marshal JWKS: %v", err))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(fmt.Sprintf("oidc_stub: listen: %v", err))
	}
	addr := ln.Addr().String()
	issuer := "http://" + addr

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":   issuer,
			"jwks_uri": issuer + "/jwks",
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(jwksBytes)
	})

	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)

	return &OIDCStub{
		addr:    addr,
		srv:     srv,
		privJWK: privJWK,
	}
}

// IssuerURL returns the stub's OIDC issuer URL.
func (s *OIDCStub) IssuerURL() string {
	return "http://" + s.addr
}

// Stop shuts down the OIDC stub server.
func (s *OIDCStub) Stop() {
	if s.srv != nil {
		s.srv.Close()
	}
}

// SignJWT creates a signed OIDC JWT valid for this stub's issuer and default client ID.
func (s *OIDCStub) SignJWT(sub, username, displayName string) string {
	return s.SignJWTWithOptions(sub, s.IssuerURL(), []string{defaultClientID}, username, displayName)
}

// SignJWTWithOptions creates a signed OIDC JWT with explicit issuer and audience claims.
func (s *OIDCStub) SignJWTWithOptions(sub, iss string, aud []string, username, displayName string) string {
	return s.signJWT(sub, iss, aud, username, displayName, time.Now().Add(time.Hour))
}

func (s *OIDCStub) signJWT(sub, iss string, aud []string, username, displayName string, expiry time.Time) string {
	b := jwt.NewBuilder().
		Issuer(iss).
		IssuedAt(time.Now()).
		Expiration(expiry).
		Claim("preferred_username", username).
		Claim("name", displayName)
	if sub != "" {
		b = b.Subject(sub)
	}
	if len(aud) > 0 {
		b = b.Audience(aud)
	}
	tok, err := b.Build()
	if err != nil {
		panic(fmt.Sprintf("oidc_stub: build JWT: %v", err))
	}

	signedBytes, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), s.privJWK))
	if err != nil {
		panic(fmt.Sprintf("oidc_stub: sign JWT: %v", err))
	}
	return string(signedBytes)
}
