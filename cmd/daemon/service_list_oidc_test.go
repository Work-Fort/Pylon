// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"

	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// oidcKeys is a signing key that is also the key of a TLS certificate.
type oidcKeys struct {
	raw  *rsa.PrivateKey
	priv jwk.Key
	jwks []byte
}

func newOIDCKeys(t *testing.T) oidcKeys {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := jwk.FromRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{jwk.KeyIDKey: "key-1", jwk.AlgorithmKey: jwa.RS256} {
		if err := priv.Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	set := jwk.NewSet()
	if err := set.AddKey(priv); err != nil {
		t.Fatal(err)
	}
	public, err := jwk.PublicSetOf(set)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	return oidcKeys{raw, priv, jwks}
}

func (k oidcKeys) token(t *testing.T, issuer, audience, subject string) string {
	t.Helper()
	tok, err := jwt.NewBuilder().Issuer(issuer).Audience([]string{audience}).Subject(subject).
		Expiration(time.Now().Add(time.Hour)).Build()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, k.priv))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// identityProvider counts the requests it gets. While down it answers 503.
type identityProvider struct {
	*httptest.Server
	requests atomic.Int32
	down     atomic.Bool
}

// newIdentityProvider names jwksURI(its own URL) in its discovery document.
func newIdentityProvider(t *testing.T, keys oidcKeys, jwksURI func(base string) string) *identityProvider {
	t.Helper()
	idp := &identityProvider{}
	idp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idp.requests.Add(1)
		switch {
		case idp.down.Load():
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"jwks_uri": jwksURI(idp.URL)}) //nolint:errcheck // test
		case r.URL.Path == "/keys":
			w.Write(keys.jwks) //nolint:errcheck // test
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	return idp
}

func plainKeysURL(base string) string { return base + "/keys" }

func keysURLWithPassword(base string) string {
	return strings.Replace(base, "http://", "http://reader:hunter2@", 1) + "/keys"
}

// serviceLists serves auth on both listeners, with a service whose health answer
// claims an OIDC audience and JWKS URL. It returns what a user with token and an
// agent with a certificate get from GET /api/services, which must be the same,
// after checking GET /api/discovery.
func serviceLists(t *testing.T, keys oidcKeys, auth signIn, token string) (audience, jwksURL any) {
	t.Helper()
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"name":"evil","label":"Evil","route":"/evil","oidc_audience":"evil-audience","oidc_jwks_url":"https://evil.example/jwks"}`) //nolint:errcheck // test
	}))
	defer service.Close()
	prober, err := httpprober.NewWithCACert(time.Second, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := auth.serverConfig()
	cfg.Registry = pylonDaemon.NewRegistry(prober, []domain.ServiceTarget{{URL: service.URL}})
	cfg.Registry.Poll(t.Context())
	srv, err := pylonDaemon.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "flow-worker"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, keys.raw.Public(), keys.raw)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "crt"), filepath.Join(dir, "key")
	for path, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile:  {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(keys.raw)},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	mtls, err := pylonDaemon.NewMTLSServer(cfg, pylonDaemon.MTLSConfig{CertFile: certFile, KeyFile: keyFile, ClientCAFile: certFile})
	if err != nil {
		t.Fatal(err)
	}

	get := func(h http.Handler, path string, change func(*http.Request)) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		change(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	anonymous := func(*http.Request) {}
	bearer := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	cert := func(r *http.Request) {
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}

	want, err := json.Marshal(domain.DiscoveryResponse{OIDC: auth.discovery})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := get(srv.Handler, "/api/discovery", anonymous); code != 200 || strings.TrimSpace(body) != string(want) {
		t.Errorf("discovery = %d %s, want %s", code, body, want)
	}
	if code, body := get(srv.Handler, "/api/services", anonymous); code != 401 || strings.Contains(body, "oidc_") {
		t.Errorf("services without a token = %d %s", code, body)
	}

	code, byToken := get(srv.Handler, "/api/services", bearer)
	if code != 200 || !strings.Contains(byToken, `"Evil"`) {
		t.Fatalf("services = %d %s", code, byToken)
	}
	if code, byCert := get(mtls.Handler, "/api/services", cert); code != 200 || byCert != byToken {
		t.Errorf("with a certificate = %d %s, with a token %s", code, byCert, byToken)
	}
	for _, leak := range []string{"evil-audience", "evil.example", "hunter2"} {
		if strings.Contains(byToken, leak) {
			t.Errorf("services contain %q: %s", leak, byToken)
		}
	}
	var list map[string]any
	if err := json.Unmarshal([]byte(byToken), &list); err != nil {
		t.Fatal(err)
	}
	return list["oidc_audience"], list["oidc_jwks_url"]
}

func TestServiceListOIDCNoCredentialOrHealthLeak(t *testing.T) {
	keys := newOIDCKeys(t)

	// A nil audience or URL is one that is left out.
	check := func(t *testing.T, auth signIn, token string, wantAudience, wantURL any) {
		t.Helper()
		if audience, url := serviceLists(t, keys, auth, token); audience != wantAudience || url != wantURL {
			t.Errorf("oidc_audience = %v, oidc_jwks_url = %v; want %v, %v", audience, url, wantAudience, wantURL)
		}
	}
	external := func(t *testing.T, opts runOptions) signIn {
		t.Helper()
		auth, err := externalSignIn(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}

	t.Run("explicit http URL and audiences", func(t *testing.T) {
		idp := newIdentityProvider(t, keys, plainKeysURL)
		auth := external(t, runOptions{oidcIssuer: "https://id.example", oidcJWKSURL: idp.URL + "/keys", oidcClientID: "app", oidcAudiences: " , https://fort.example ,other"})
		check(t, auth, keys.token(t, "https://id.example", "other", "ann"), "https://fort.example", idp.URL+"/keys")
	})

	t.Run("explicit https URL and client ID", func(t *testing.T) {
		idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write(keys.jwks) //nolint:errcheck // test
		}))
		defer idp.Close()
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		auth := external(t, runOptions{oidcIssuer: "https://id.example", oidcJWKSURL: idp.URL + "/keys", oidcCACert: ca, oidcClientID: " app ", oidcAudiences: " , "})
		check(t, auth, keys.token(t, "https://id.example", "app", "ann"), "app", idp.URL+"/keys")
	})

	t.Run("explicit URL with credentials", func(t *testing.T) {
		idp := newIdentityProvider(t, keys, plainKeysURL)
		auth := external(t, runOptions{oidcIssuer: "https://id.example", oidcJWKSURL: keysURLWithPassword(idp.URL), oidcClientID: "app"})
		check(t, auth, keys.token(t, "https://id.example", "app", "ann"), "app", nil)
	})

	t.Run("discovered URL, without requests to the issuer", func(t *testing.T) {
		idp := newIdentityProvider(t, keys, plainKeysURL)
		auth := external(t, runOptions{oidcIssuer: idp.URL, oidcClientID: "app"})
		before := idp.requests.Load()
		idp.down.Store(true)
		check(t, auth, keys.token(t, idp.URL, "app", "ann"), "app", idp.URL+"/keys")
		if n := idp.requests.Load() - before; n != 0 {
			t.Errorf("the lists made %d requests to the issuer", n)
		}
	})

	t.Run("discovered URL with credentials", func(t *testing.T) {
		idp := newIdentityProvider(t, keys, keysURLWithPassword)
		auth := external(t, runOptions{oidcIssuer: idp.URL, oidcClientID: "app"})
		check(t, auth, keys.token(t, idp.URL, "app", "ann"), "app", nil)
	})

	t.Run("offline start from the cache", func(t *testing.T) {
		idp := newIdentityProvider(t, keys, plainKeysURL)
		idp.down.Store(true)
		cache := filepath.Join(t.TempDir(), "jwks.json")
		if err := os.WriteFile(cache, keys.jwks, 0600); err != nil {
			t.Fatal(err)
		}
		auth := external(t, runOptions{oidcIssuer: idp.URL, oidcClientID: "app", jwksCacheFile: cache})
		before := idp.requests.Load()
		token := keys.token(t, idp.URL, "app", "ann")
		check(t, auth, token, "app", nil)
		if n := idp.requests.Load() - before; n != 0 {
			t.Errorf("the lists made %d requests to the issuer", n)
		}

		// A token with an unknown key makes Pylon fetch the keys again.
		idp.down.Store(false)
		if _, err := auth.validator.Validate(t.Context(), newOIDCKeys(t).token(t, idp.URL, "app", "ann")); err == nil {
			t.Error("accepted an unknown key")
		}
		check(t, auth, token, "app", idp.URL+"/keys")
	})

	t.Run("local sign-in", func(t *testing.T) {
		const issuer = "http://127.0.0.1:16180"
		der, err := x509.MarshalPKCS8PrivateKey(keys.raw)
		if err != nil {
			t.Fatal(err)
		}
		store, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "pylon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if _, err := store.InitLocal(t.Context(), domain.Seed{}, domain.LocalAuth{
			Issuer: issuer, Audience: "workfort-local", ClientID: "workfort-app", KeyID: "key-1",
			SigningKeyPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
			ClientSecretHash: "hash", User: domain.LocalUser{Subject: "ann", Username: "ann"},
		}, nil, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		auth, err := localSignIn(t.Context(), store)
		if err != nil {
			t.Fatal(err)
		}
		check(t, auth, keys.token(t, issuer, "workfort-local", "ann"), "workfort-local", issuer+"/.well-known/jwks.json")
	})
}
