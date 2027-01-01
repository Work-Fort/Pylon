// SPDX-License-Identifier: Apache-2.0
package localauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charmbracelet/log"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

const (
	testIssuer = "http://127.0.0.1:16180"
	testHost   = "127.0.0.1:16180"
	verifier   = "verifier-verifier-verifier-verifier-verifier"

	clientSecret = "client-secret"
)

func pkcs8(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func rsaKey(t *testing.T, bits int) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return pkcs8(t, key)
}

func testAuth(t *testing.T) domain.LocalAuth {
	return domain.LocalAuth{
		Issuer: testIssuer, Audience: "workfort-local", ClientID: "workfort-app", KeyID: "key-1",
		SigningKeyPEM: rsaKey(t, 2048), ClientSecretHash: hashToken(clientSecret),
		User: domain.LocalUser{Subject: "user-uuid", Username: "john-doe", DisplayName: "John Doe"},
	}
}

func openStore(t *testing.T, path string) domain.Store {
	t.Helper()
	store, err := sqlite.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func initStore(t *testing.T, path string, auth domain.LocalAuth) domain.Store {
	t.Helper()
	store := openStore(t, path)
	if _, err := store.InitLocal(context.Background(), domain.Seed{}, auth, nil, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	return store
}

type fixture struct {
	*testing.T
	p    *Provider
	path string
	mu   sync.Mutex
	time time.Time
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.time = f.time.Add(d)
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{T: t, path: filepath.Join(t.TempDir(), "pylon.db"), time: time.Now()}
	p, err := New(context.Background(), initStore(t, f.path, testAuth(t)))
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.time
	}
	f.p = p
	return f
}

func (f *fixture) do(r *http.Request) *httptest.ResponseRecorder {
	f.Helper()
	h, ok := f.p.Routes()[r.URL.Path]
	if !ok {
		f.Fatalf("no route %s", r.URL.Path)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	for name := range w.Header() {
		if strings.HasPrefix(name, "Access-Control-") {
			f.Errorf("%s sends %s", r.URL.Path, name)
		}
	}
	return w
}

// with returns base with the given name, value pairs replaced. An empty value
// removes the parameter.
func with(base url.Values, pairs ...string) url.Values {
	v := maps.Clone(base)
	for i := 0; i < len(pairs); i += 2 {
		v.Set(pairs[i], pairs[i+1])
		if pairs[i+1] == "" {
			v.Del(pairs[i])
		}
	}
	return v
}

func authorizeParams() url.Values {
	digest := sha256.Sum256([]byte(verifier))
	return url.Values{
		"response_type": {"code"}, "client_id": {"workfort-app"}, "redirect_uri": {redirectURI},
		"scope": {"openid profile email groups offline_access"}, "state": {"st&te"}, "nonce": {"n0nce"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"},
	}
}

func (f *fixture) authorize(q url.Values) *httptest.ResponseRecorder {
	f.Helper()
	r := httptest.NewRequest("GET", authorizePath+"?"+q.Encode(), nil)
	r.Host = testHost
	return f.do(r)
}

// callback returns the parameters sent to the client.
func (f *fixture) callback(w *httptest.ResponseRecorder) url.Values {
	f.Helper()
	target, query, _ := strings.Cut(w.Header().Get("Location"), "?")
	if w.Code != http.StatusFound || target != redirectURI || w.Body.Len() != 0 {
		f.Fatalf("authorize = %d to %q, body %q; want a redirect to the client", w.Code, target, w.Body)
	}
	v, err := url.ParseQuery(query)
	if err != nil {
		f.Fatal(err)
	}
	return v
}

func (f *fixture) code(q url.Values) string {
	f.Helper()
	v := f.callback(f.authorize(q))
	if v.Get("code") == "" || v.Get("error") != "" || v.Get("state") != q.Get("state") {
		f.Fatalf("callback = %v, want code and state", v)
	}
	return v.Get("code")
}

func exchange(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"workfort-app"}, "redirect_uri": {redirectURI},
		"code": {code}, "code_verifier": {verifier}, "client_secret": {clientSecret},
	}
}

func refreshForm(token string) url.Values {
	return url.Values{
		"grant_type": {"refresh_token"}, "client_id": {"workfort-app"}, "refresh_token": {token}, "client_secret": {clientSecret},
	}
}

type tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (f *fixture) post(form url.Values) *httptest.ResponseRecorder {
	f.Helper()
	r := httptest.NewRequest("POST", tokenPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Host = testHost
	return f.do(r)
}

func (f *fixture) tokens(form url.Values) tokens {
	f.Helper()
	w := f.post(form)
	var out tokens
	if err := json.Unmarshal(w.Body.Bytes(), &out); w.Code != http.StatusOK || err != nil {
		f.Fatalf("token = %d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		f.Error("token response may be cached")
	}
	return out
}

func (f *fixture) rejected(form url.Values, status int, code string) {
	f.Helper()
	w := f.post(form)
	var out map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != status || out["error"] != code {
		f.Errorf("token = %d %s, want %d %s", w.Code, w.Body, status, code)
	}
}

func TestNewRefusesUnusableState(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := testAuth(t)
	cases := map[string]struct {
		change func(*domain.LocalAuth)
		want   string
	}{
		"public host":    {func(a *domain.LocalAuth) { a.Issuer = "http://pylon:18000" }, "loopback"},
		"public address": {func(a *domain.LocalAuth) { a.Issuer = "http://10.0.0.1:18000" }, "loopback"},
		"lookalike host": {func(a *domain.LocalAuth) { a.Issuer = "http://127.0.0.1.example.com" }, "loopback"},
		"trailing slash": {func(a *domain.LocalAuth) { a.Issuer += "/" }, "trailing slash"},
		"user info":      {func(a *domain.LocalAuth) { a.Issuer = "http://x@127.0.0.1" }, "must be"},
		"no issuer":      {func(a *domain.LocalAuth) { a.Issuer = "" }, "no issuer"},
		"no audience":    {func(a *domain.LocalAuth) { a.Audience = "" }, "no audience"},
		"no client":      {func(a *domain.LocalAuth) { a.ClientID = "" }, "no client ID"},
		"no key ID":      {func(a *domain.LocalAuth) { a.KeyID = "" }, "no key ID"},
		"no key":         {func(a *domain.LocalAuth) { a.SigningKeyPEM = "" }, "no signing key"},
		"no user":        {func(a *domain.LocalAuth) { a.User.Subject = "" }, "no user ID"},
		"no username":    {func(a *domain.LocalAuth) { a.User.Username = "" }, "no username"},
		"not PEM":        {func(a *domain.LocalAuth) { a.SigningKeyPEM = "sekret" }, "PEM"},
		"not RSA":        {func(a *domain.LocalAuth) { a.SigningKeyPEM = pkcs8(t, ecKey) }, "RSA"},
		"no secret":      {func(a *domain.LocalAuth) { a.ClientSecretHash = "" }, "pylon local-secret reset"},
		"short key":      {func(a *domain.LocalAuth) { a.SigningKeyPEM = rsaKey(t, 1024) }, "2048"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			auth := good
			c.change(&auth)
			_, err := New(context.Background(), initStore(t, filepath.Join(t.TempDir(), "db"), auth))
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "sekret") {
				t.Errorf("New = %v, want an error with %q", err, c.want)
			}
		})
	}
	t.Run("not initialized", func(t *testing.T) {
		_, err := New(context.Background(), openStore(t, filepath.Join(t.TempDir(), "db")))
		if err == nil || !strings.Contains(err.Error(), "local-init") {
			t.Errorf("New = %v, want a hint at local-init", err)
		}
	})
	for _, issuer := range []string{"http://localhost:16180", "http://[::1]:16180", "http://127.0.0.2", "https://127.0.0.1:443"} {
		if _, _, err := parseIssuer(issuer); err != nil {
			t.Errorf("parseIssuer(%q) = %v", issuer, err)
		}
	}
}

func TestSignIn(t *testing.T) {
	f := setup(t)
	got := f.tokens(exchange(f.code(authorizeParams())))
	if got.TokenType != "Bearer" || got.ExpiresIn != 3600 || got.RefreshToken == "" || got.Scope != "openid profile offline_access" {
		t.Errorf("token response = %+v", got)
	}

	// Check the ID token with nothing but the published key, as services do.
	r := httptest.NewRequest("GET", "http://pylon:18000"+jwksPath, nil)
	body := f.do(r).Body.Bytes()
	var raw struct{ Keys []map[string]any }
	if err := json.Unmarshal(body, &raw); err != nil || len(raw.Keys) != 1 {
		t.Fatalf("JWKS = %s, %v", body, err)
	}
	for _, private := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, ok := raw.Keys[0][private]; ok {
			t.Errorf("JWKS publishes the private member %q", private)
		}
	}
	set, err := jwk.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := jws.Parse([]byte(got.IDToken))
	if err != nil {
		t.Fatal(err)
	}
	h := msg.Signatures()[0].ProtectedHeaders()
	alg, _ := h.Algorithm()
	if keyID, _ := h.KeyID(); alg != jwa.RS256() || keyID != "key-1" {
		t.Errorf("header alg %s kid %s, want RS256 and key-1", alg, keyID)
	}
	tok, err := jwt.Parse([]byte(got.IDToken), jwt.WithKeySet(set), jwt.WithIssuer(testIssuer),
		jwt.WithSubject("user-uuid"), jwt.WithAudience("workfort-local"), jwt.WithAudience("workfort-app"),
		jwt.WithClaimValue("preferred_username", "john-doe"), jwt.WithClaimValue("name", "John Doe"),
		jwt.WithClaimValue("nonce", "n0nce"), jwt.WithClaimValue("azp", "workfort-app"))
	if err != nil {
		t.Fatalf("ID token: %v", err)
	}
	issuedAt, _ := tok.IssuedAt()
	expiration, _ := tok.Expiration()
	if issuedAt.Unix() != f.time.Unix() || expiration.Sub(issuedAt) != time.Hour {
		t.Errorf("iat %v, exp %v", issuedAt, expiration)
	}

	for name, raw := range map[string]string{"ID": got.IDToken, "access": got.AccessToken} {
		claims, err := f.p.Validate(context.Background(), raw)
		if err != nil || claims.Subject != "user-uuid" || claims.Username != "john-doe" || claims.Issuer != testIssuer {
			t.Errorf("Validate(%s token) = %+v, %v", name, claims, err)
		}
		if !claims.ExpiresAt.Equal(expiration) {
			t.Errorf("%s token: ExpiresAt = %v, want %v", name, claims.ExpiresAt, expiration)
		}
		claims.AuthMethod = domain.AuthOIDC
		if role := domain.ResolveRole(claims, []domain.PrincipalRef{f.p.Admin()}, nil, nil); role != domain.RoleSuperAdmin {
			t.Errorf("role = %v, want super admin", role)
		}
	}

	if got := f.tokens(exchange(f.code(with(authorizeParams(), "scope", "openid")))); got.RefreshToken != "" || got.Scope != "openid profile" {
		t.Errorf("without offline_access: refresh token %t, scope %q", got.RefreshToken != "", got.Scope)
	}
}

func TestValidateRejects(t *testing.T) {
	f := setup(t)
	build := func(change func(*jwt.Builder) *jwt.Builder) jwt.Token {
		tok, err := change(jwt.NewBuilder().Issuer(testIssuer).Subject("user-uuid").Audience([]string{"workfort-local"}).
			IssuedAt(f.time).Expiration(f.time.Add(time.Hour))).Build()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	same := func(b *jwt.Builder) *jwt.Builder { return b }
	sign := func(tok jwt.Token, opt jwt.SignOption) string {
		raw, err := jwt.Sign(tok, opt)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	ours := jwt.WithKey(jwa.RS256(), f.p.key)
	if _, err := f.p.Validate(context.Background(), sign(build(same), ours)); err != nil {
		t.Fatalf("baseline token: %v", err)
	}
	otherRaw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := jwk.Pem(f.p.public)
	if err != nil {
		t.Fatal(err)
	}
	noExpiry := build(same)
	if err := noExpiry.Remove(jwt.ExpirationKey); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"garbage":   "x.y.z",
		"empty":     "",
		"other key": sign(build(same), jwt.WithKey(jwa.RS256(), otherRaw)),
		"unsigned":  sign(build(same), jwt.WithInsecureNoSignature()),
		"HMAC":      sign(build(same), jwt.WithKey(jwa.HS256(), pubPEM)),
		"issuer":    sign(build(func(b *jwt.Builder) *jwt.Builder { return b.Issuer("http://127.0.0.1:1") }), ours),
		"audience":  sign(build(func(b *jwt.Builder) *jwt.Builder { return b.Audience([]string{"workfort-app"}) }), ours),
		"subject":   sign(build(func(b *jwt.Builder) *jwt.Builder { return b.Subject("other") }), ours),
		"expired":   sign(build(func(b *jwt.Builder) *jwt.Builder { return b.Expiration(f.time.Add(-time.Minute)) }), ours),
		"no expiry": sign(noExpiry, ours),
	} {
		if _, err := f.p.Validate(context.Background(), raw); err != domain.ErrInvalidToken {
			t.Errorf("%s: Validate = %v, want ErrInvalidToken", name, err)
		}
	}
}

func TestAuthorizeRejects(t *testing.T) {
	f := setup(t)
	base := authorizeParams()

	repeated := func(name string) url.Values {
		v := maps.Clone(base)
		v[name] = []string{base.Get(name), base.Get(name)}
		return v
	}
	for name, q := range map[string]url.Values{
		"unknown client":    with(base, "client_id", "other"),
		"no client":         with(base, "client_id", ""),
		"repeated client":   repeated("client_id"),
		"no redirect":       with(base, "redirect_uri", ""),
		"localhost":         with(base, "redirect_uri", "http://localhost:16199/auth/callback"),
		"other port":        with(base, "redirect_uri", "http://127.0.0.1:16198/auth/callback"),
		"longer path":       with(base, "redirect_uri", redirectURI+"/x"),
		"added query":       with(base, "redirect_uri", redirectURI+"?x=1"),
		"other host":        with(base, "redirect_uri", "http://evil.example.com/auth/callback"),
		"repeated redirect": repeated("redirect_uri"),
	} {
		if w := f.authorize(q); w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
			t.Errorf("%s: %d to %q, want 400 without a redirect", name, w.Code, w.Header().Get("Location"))
		}
	}

	for name, c := range map[string]struct {
		q    url.Values
		want string
	}{
		"implicit flow":      {with(base, "response_type", "id_token"), "unsupported_response_type"},
		"hybrid flow":        {with(base, "response_type", "code id_token"), "unsupported_response_type"},
		"no response type":   {with(base, "response_type", ""), "unsupported_response_type"},
		"fragment response":  {with(base, "response_mode", "fragment"), "invalid_request"},
		"no challenge":       {with(base, "code_challenge", ""), "invalid_request"},
		"short challenge":    {with(base, "code_challenge", "abc"), "invalid_request"},
		"plain challenge":    {with(base, "code_challenge_method", "plain"), "invalid_request"},
		"no method":          {with(base, "code_challenge_method", ""), "invalid_request"},
		"repeated challenge": {repeated("code_challenge"), "invalid_request"},
		"long nonce":         {with(base, "nonce", strings.Repeat("n", 513)), "invalid_request"},
		"no openid scope":    {with(base, "scope", "profile"), "invalid_scope"},
	} {
		v := f.callback(f.authorize(c.q))
		if v.Get("error") != c.want || v.Has("code") || v.Get("state") != "st&te" {
			t.Errorf("%s: callback = %v, want %s", name, v, c.want)
		}
	}
	if v := f.callback(f.authorize(repeated("state"))); v.Get("error") != "invalid_request" || v.Has("state") {
		t.Errorf("repeated state: callback = %v", v)
	}
	if len(f.p.codes) != 0 {
		t.Errorf("%d codes issued for rejected requests", len(f.p.codes))
	}
}

func TestHostAndMethod(t *testing.T) {
	f := setup(t)
	request := func(method, path, host string) int {
		r := httptest.NewRequest(method, path+"?"+authorizeParams().Encode(), nil)
		r.Host = host
		return f.do(r).Code
	}
	for _, host := range []string{"pylon:18000", "evil.example.com", "127.0.0.1", "127.0.0.1:18000", "localhost:16180", ""} {
		if got := request("GET", authorizePath, host); got != http.StatusMisdirectedRequest {
			t.Errorf("authorize at %q = %d, want 421", host, got)
		}
		if got := request("POST", tokenPath, host); got != http.StatusMisdirectedRequest {
			t.Errorf("token at %q = %d, want 421", host, got)
		}
	}
	for _, host := range []string{testHost, "pylon:18000"} {
		for _, path := range []string{jwksPath, configurationPath} {
			if got := request("GET", path, host); got != http.StatusOK {
				t.Errorf("%s at %s = %d, want 200", path, host, got)
			}
		}
	}
	for path, method := range map[string]string{authorizePath: "POST", tokenPath: "GET", jwksPath: "OPTIONS", configurationPath: "OPTIONS"} {
		if got := request(method, path, testHost); got != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 405", method, path, got)
		}
	}
	for host, want := range map[string]string{"127.0.0.1:80": "127.0.0.1", "LOCALHOST": "localhost", "[::1]:80": "[::1]"} {
		if got := normalizeHost("http", host); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestConfiguration(t *testing.T) {
	f := setup(t)
	var doc map[string]any
	if err := json.Unmarshal(f.do(httptest.NewRequest("GET", configurationPath, nil)).Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"issuer": testIssuer, "authorization_endpoint": testIssuer + authorizePath,
		"token_endpoint": testIssuer + tokenPath, "jwks_uri": testIssuer + jwksPath,
	} {
		if doc[name] != want {
			t.Errorf("%s = %v, want %s", name, doc[name], want)
		}
	}
	if got := doc["token_endpoint_auth_methods_supported"]; !reflect.DeepEqual(got, []any{"client_secret_post"}) {
		t.Errorf("token_endpoint_auth_methods_supported = %v", got)
	}
	if d := f.p.Discovery(); d.IssuerURL != testIssuer || d.ClientID != "workfort-app" {
		t.Errorf("Discovery = %+v", d)
	}
}

func TestCodeExchangeRejects(t *testing.T) {
	f := setup(t)
	for name, change := range map[string][]string{
		"wrong verifier":    {"code_verifier", strings.Repeat("x", 43)},
		"no verifier":       {"code_verifier", ""},
		"short verifier":    {"code_verifier", "short"},
		"other redirect":    {"redirect_uri", "http://127.0.0.1:1/auth/callback"},
		"no redirect":       {"redirect_uri", ""},
		"unknown code":      {"code", "unknown"},
		"no code":           {"code", ""},
		"challenge instead": {"code_verifier", authorizeParams().Get("code_challenge")},
	} {
		t.Run(name, func(t *testing.T) {
			f.rejected(with(exchange(f.code(authorizeParams())), change...), http.StatusBadRequest, "invalid_grant")
		})
	}

	form := exchange(f.code(authorizeParams()))
	f.rejected(with(form, "code_verifier", strings.Repeat("x", 43)), http.StatusBadRequest, "invalid_grant")
	f.rejected(form, http.StatusBadRequest, "invalid_grant") // the failed attempt used the code up

	form = exchange(f.code(authorizeParams()))
	f.rejected(with(form, "client_id", "other"), http.StatusUnauthorized, "invalid_client")
	f.rejected(with(form, "client_id", ""), http.StatusUnauthorized, "invalid_client")
	f.rejected(with(form, "grant_type", "password"), http.StatusBadRequest, "unsupported_grant_type")
	form["code"] = append(form["code"], "x")
	f.rejected(form, http.StatusBadRequest, "invalid_request")

	// Parameters in the URL don't count.
	r := httptest.NewRequest("POST", tokenPath+"?"+exchange(f.code(authorizeParams())).Encode(), nil)
	r.Host = testHost
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if w := f.do(r); w.Code != http.StatusUnauthorized {
		t.Errorf("parameters in the URL: %d, want 401", w.Code)
	}
}

func TestClientSecretIsRequired(t *testing.T) {
	f := setup(t)
	used := f.tokens(exchange(f.code(authorizeParams())))
	latest := f.tokens(refreshForm(used.RefreshToken))
	code := f.code(authorizeParams())
	usedCode := exchange(f.code(authorizeParams()))
	fromUsedCode := f.tokens(usedCode)

	type attempt struct {
		change func(url.Values)
		target string
		header string
		status int
		code   string
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("workfort-app:"+clientSecret))
	remove := func(v url.Values) { v.Del("client_secret") }
	attempts := map[string]attempt{
		"missing":       {change: remove, status: 401, code: "invalid_client"},
		"empty":         {change: func(v url.Values) { v.Set("client_secret", "") }, status: 401, code: "invalid_client"},
		"wrong":         {change: func(v url.Values) { v.Set("client_secret", "other") }, status: 401, code: "invalid_client"},
		"the hash":      {change: func(v url.Values) { v.Set("client_secret", hashToken(clientSecret)) }, status: 401, code: "invalid_client"},
		"repeated":      {change: func(v url.Values) { v.Add("client_secret", clientSecret) }, status: 400, code: "invalid_request"},
		"in the URL":    {change: remove, target: "?client_secret=" + clientSecret, status: 401, code: "invalid_client"},
		"basic header":  {change: remove, header: basic, status: 401, code: "invalid_client"},
		"bearer header": {change: remove, header: "Bearer " + clientSecret, status: 401, code: "invalid_client"},
	}
	// The used ones would revoke a sign-in if they were looked at.
	for grant, form := range map[string]url.Values{
		"code": exchange(code), "used code": usedCode,
		"refresh token": refreshForm(latest.RefreshToken), "used refresh token": refreshForm(used.RefreshToken),
	} {
		for name, a := range attempts {
			v := url.Values{}
			for key, values := range form {
				v[key] = slices.Clone(values)
			}
			a.change(v)
			r := httptest.NewRequest("POST", tokenPath+a.target, strings.NewReader(v.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if a.header != "" {
				r.Header.Set("Authorization", a.header)
			}
			r.Host = testHost
			w := f.do(r)
			var out map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != a.status || out["error"] != a.code {
				t.Errorf("%s, secret %s: %d %s, want %d %s", grant, name, w.Code, w.Body, a.status, a.code)
			}
		}
	}

	f.tokens(exchange(code))
	f.tokens(refreshForm(latest.RefreshToken))
	f.tokens(refreshForm(fromUsedCode.RefreshToken))
}

func TestSecretResetAppliesAtOnce(t *testing.T) {
	f := setup(t)
	old := f.tokens(exchange(f.code(authorizeParams())))
	secret, hash := NewClientSecret()
	// Through another connection, as the command does.
	if err := openStore(t, f.path).ResetClientSecret(context.Background(), hash, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.rejected(refreshForm(old.RefreshToken), http.StatusUnauthorized, "invalid_client")
	f.rejected(with(refreshForm(old.RefreshToken), "client_secret", secret), http.StatusBadRequest, "invalid_grant")
	form := exchange(f.code(authorizeParams()))
	f.rejected(form, http.StatusUnauthorized, "invalid_client")
	f.tokens(with(form, "client_secret", secret))
}

func TestCodeExpiry(t *testing.T) {
	f := setup(t)
	form := exchange(f.code(authorizeParams()))
	f.advance(59 * time.Second)
	f.tokens(form)

	form = exchange(f.code(authorizeParams()))
	f.advance(60 * time.Second)
	f.rejected(form, http.StatusBadRequest, "invalid_grant")
}

func TestCodeReuseRevokesRefreshToken(t *testing.T) {
	f := setup(t)
	other := f.tokens(exchange(f.code(authorizeParams())))
	form := exchange(f.code(authorizeParams()))
	got := f.tokens(form)
	f.rejected(form, http.StatusBadRequest, "invalid_grant")
	f.rejected(refreshForm(got.RefreshToken), http.StatusBadRequest, "invalid_grant")
	f.tokens(refreshForm(other.RefreshToken))
}

func TestConcurrentExchange(t *testing.T) {
	f := setup(t)
	form := exchange(f.code(authorizeParams()))
	var wg sync.WaitGroup
	results := make(chan int, 8)
	for range cap(results) {
		wg.Go(func() { results <- f.post(form).Code })
	}
	wg.Wait()
	close(results)
	ok := 0
	for status := range results {
		if status == http.StatusOK {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("%d exchanges of one code succeeded, want 1", ok)
	}
}

func TestPendingCodesAreBounded(t *testing.T) {
	f := setup(t)
	for range maxCodes {
		f.code(authorizeParams())
	}
	if v := f.callback(f.authorize(authorizeParams())); v.Get("error") != "temporarily_unavailable" {
		t.Errorf("callback = %v, want temporarily_unavailable", v)
	}
	f.advance(codeTTL)
	f.code(authorizeParams())
}

func TestRefreshRotation(t *testing.T) {
	f := setup(t)
	first := f.tokens(exchange(f.code(authorizeParams())))
	second := f.tokens(refreshForm(first.RefreshToken))
	if second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
		t.Fatal("the refresh token was not rotated")
	}
	tok, err := jwt.ParseInsecure([]byte(second.IDToken))
	if err != nil {
		t.Fatal(err)
	}
	if subject, _ := tok.Subject(); tok.Has("nonce") || subject != "user-uuid" {
		t.Errorf("refreshed ID token: subject %q, nonce present %t", subject, tok.Has("nonce"))
	}

	// Rotation survives a restart, and the database never holds a token.
	p, err := New(context.Background(), openStore(t, f.path))
	if err != nil {
		t.Fatal(err)
	}
	p.now, f.p = f.p.now, p
	third := f.tokens(refreshForm(second.RefreshToken))
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT token_hash FROM local_refresh_tokens`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	stored := map[string]bool{}
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			t.Fatal(err)
		}
		stored[hash] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 || stored[third.RefreshToken] || !stored[hashToken(third.RefreshToken)] {
		t.Errorf("stored %d refresh tokens, want the hashes of 3", len(stored))
	}

	// A replayed token ends the sign-in, including its newest token.
	f.rejected(refreshForm(first.RefreshToken), http.StatusBadRequest, "invalid_grant")
	f.rejected(refreshForm(third.RefreshToken), http.StatusBadRequest, "invalid_grant")

	for _, bad := range []string{"", "unknown"} {
		f.rejected(refreshForm(bad), http.StatusBadRequest, "invalid_grant")
	}
}

func TestRefreshTokenExpires(t *testing.T) {
	f := setup(t)
	f.advance(-refreshTTL) // the store uses the real time
	got := f.tokens(exchange(f.code(authorizeParams())))
	f.rejected(refreshForm(got.RefreshToken), http.StatusBadRequest, "invalid_grant")
}

func TestLogsHoldNoSecrets(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Default()
	log.SetDefault(log.NewWithOptions(&buf, log.Options{Level: log.DebugLevel}))
	defer log.SetDefault(previous)

	f := setup(t)
	form := exchange(f.code(authorizeParams()))
	got := f.tokens(form)
	next := f.tokens(refreshForm(got.RefreshToken))
	f.rejected(refreshForm(got.RefreshToken), http.StatusBadRequest, "invalid_grant")
	f.rejected(form, http.StatusBadRequest, "invalid_grant")
	f.rejected(with(form, "client_secret", "wrong-secret"), http.StatusUnauthorized, "invalid_client")
	f.p.store.(interface{ Close() error }).Close() //nolint:errcheck // provokes a store error
	f.post(refreshForm(next.RefreshToken))

	logged := buf.String()
	if strings.Count(logged, "\n") < 3 {
		t.Fatalf("want both reuse warnings and the store error in the log, got:\n%s", logged)
	}
	for _, secret := range []string{clientSecret, hashToken(clientSecret), "wrong-secret", form.Get("code"), got.IDToken, got.AccessToken, got.RefreshToken, next.RefreshToken, hashToken(next.RefreshToken), "PRIVATE KEY"} {
		if strings.Contains(logged, secret) {
			t.Errorf("the log contains a secret:\n%s", logged)
		}
	}
}

func TestShellURLIsTheOriginOfTheRedirect(t *testing.T) {
	if got := new(Provider).ShellURL(); got != "http://127.0.0.1:16199" {
		t.Errorf("ShellURL() = %q", got)
	}
}
