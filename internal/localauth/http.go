// SPDX-License-Identifier: Apache-2.0
package localauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Paths of the endpoints.
const (
	configurationPath = "/.well-known/openid-configuration"
	jwksPath          = "/.well-known/jwks.json"
	authorizePath     = "/oauth2/authorize"
	tokenPath         = "/oauth2/token"
)

const (
	codeTTL = 60 * time.Second
	// maxCodes bounds the memory that callers can fill within codeTTL.
	maxCodes       = 1000
	maxNonceLength = 512
	maxTokenBody   = 64 << 10

	scopeOffline = "offline_access"
)

var (
	scopes = []string{"openid", "profile", scopeOffline}

	// RFC 7636: the challenge is an unpadded base64url SHA-256 digest.
	challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	verifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// grant is what an authorization code stands for.
type grant struct {
	clientID    string
	redirectURI string
	challenge   string
	nonce       string
	offline     bool
	family      string
	expiresAt   time.Time
	used        bool
}

// Routes returns the unauthenticated endpoints by path. They send no CORS
// headers, so that no web page can read a response.
func (p *Provider) Routes() map[string]http.Handler {
	return map[string]http.Handler{
		// Services fetch keys through the container network, under another host.
		configurationPath: only(http.MethodGet, p.configuration),
		jwksPath:          only(http.MethodGet, p.serveJWKS),
		authorizePath:     only(http.MethodGet, p.issuerHostOnly(p.authorize)),
		tokenPath:         only(http.MethodPost, p.issuerHostOnly(p.token)),
	}
}

func only(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
			return
		}
		next(w, r)
	}
}

// issuerHostOnly keeps web pages out that use DNS rebinding to appear as the
// same origin. It does not stop other programs, which can send any Host.
func (p *Provider) issuerHostOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if normalizeHost(p.scheme, r.Host) != p.host {
			writeError(w, http.StatusMisdirectedRequest, "invalid_request", "this endpoint is only available at the issuer's address")
			return
		}
		next(w, r)
	}
}

func (p *Provider) configuration(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.auth.Issuer,
		"authorization_endpoint":                p.auth.Issuer + authorizePath,
		"token_endpoint":                        p.auth.Issuer + tokenPath,
		"jwks_uri":                              p.auth.Issuer + jwksPath,
		"scopes_supported":                      scopes,
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported":                      []string{"iss", "sub", "aud", "azp", "iat", "exp", "nonce", "preferred_username", "name"},
	})
}

func (p *Provider) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(p.jwks) //nolint:errcheck // client went away
}

// param returns a parameter that must not be repeated (RFC 6749 section 3.1).
func param(v url.Values, name string) (value string, ok bool) {
	switch len(v[name]) {
	case 0:
		return "", true
	case 1:
		return v[name][0], true
	}
	return "", false
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed query")
		return
	}
	// Until both of these are right, nothing may be sent to the redirect URI.
	if id, ok := param(q, "client_id"); !ok || id != p.auth.ClientID {
		writeError(w, http.StatusBadRequest, "invalid_request", "unknown client_id")
		return
	}
	if uri, ok := param(q, "redirect_uri"); !ok || uri != redirectURI {
		writeError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is not registered")
		return
	}

	state, ok := param(q, "state")
	if !ok {
		redirect(w, url.Values{"error": {"invalid_request"}, "error_description": {"state is repeated"}}, "")
		return
	}
	fail := func(code, description string) {
		redirect(w, url.Values{"error": {code}, "error_description": {description}}, state)
	}
	for _, name := range []string{"response_type", "response_mode", "scope", "nonce", "code_challenge", "code_challenge_method"} {
		if _, ok := param(q, name); !ok {
			fail("invalid_request", name+" is repeated")
			return
		}
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "response_type must be code")
		return
	}
	if mode := q.Get("response_mode"); mode != "" && mode != "query" {
		fail("invalid_request", "response_mode must be query")
		return
	}
	if q.Get("code_challenge_method") != "S256" || !challengePattern.MatchString(q.Get("code_challenge")) {
		fail("invalid_request", "a PKCE code_challenge with method S256 is required")
		return
	}
	if len(q.Get("nonce")) > maxNonceLength {
		fail("invalid_request", "nonce is too long")
		return
	}
	requested := strings.Fields(q.Get("scope"))
	if !slices.Contains(requested, "openid") {
		fail("invalid_scope", "the openid scope is required")
		return
	}

	code, ok := p.newCode(grant{
		clientID:    p.auth.ClientID,
		redirectURI: redirectURI,
		challenge:   q.Get("code_challenge"),
		nonce:       q.Get("nonce"),
		offline:     slices.Contains(requested, scopeOffline),
	})
	if !ok {
		fail("temporarily_unavailable", "too many sign-ins in progress")
		return
	}
	redirect(w, url.Values{"code": {code}}, state)
}

// redirect sends params to the client. It doesn't use http.Redirect, which
// would repeat the code in a response body.
func redirect(w http.ResponseWriter, params url.Values, state string) {
	if state != "" {
		params.Set("state", state)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Location", redirectURI+"?"+params.Encode())
	w.WriteHeader(http.StatusFound)
}

// newCode stores g under a new code. It reports false if too many are pending.
func (p *Provider) newCode(g grant) (string, bool) {
	code := randomToken()
	g.family = randomToken()
	g.expiresAt = p.now().Add(codeTTL)

	p.mu.Lock()
	defer p.mu.Unlock()
	for hash, other := range p.codes {
		if !p.now().Before(other.expiresAt) {
			delete(p.codes, hash)
		}
	}
	if len(p.codes) >= maxCodes {
		return "", false
	}
	p.codes[hashToken(code)] = &g
	return code, true
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenBody)
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed form")
		return
	}
	// PostForm leaves out the URL, where secrets would end up in logs.
	form := r.PostForm
	for name := range form {
		if _, ok := param(form, name); !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "a parameter is repeated")
			return
		}
	}
	if form.Get("client_id") != p.auth.ClientID {
		writeError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}
	// Before anything else, so that a caller without the secret can neither use
	// up a code nor revoke a sign-in. pylon local-secret may replace the secret
	// while the daemon runs, so it is read every time.
	secretHash, err := p.store.ClientSecretHash(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(hashToken(form.Get("client_secret"))), []byte(secretHash)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid_client", "client_secret is missing or wrong")
		return
	}

	switch form.Get("grant_type") {
	case "authorization_code":
		p.exchangeCode(w, r, form)
	case "refresh_token":
		p.refresh(w, r, form.Get("refresh_token"))
	default:
		writeError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
	}
}

func (p *Provider) exchangeCode(w http.ResponseWriter, r *http.Request, form url.Values) {
	p.mu.Lock()
	defer p.mu.Unlock()

	const invalid = "the code is invalid, expired or already used, or does not match this request"
	g, ok := p.codes[hashToken(form.Get("code"))]
	if !ok || !p.now().Before(g.expiresAt) {
		writeError(w, http.StatusBadRequest, "invalid_grant", invalid)
		return
	}
	if g.used {
		// Either this caller or the previous one stole the code.
		log.Warn("authorization code was used twice; revoking its refresh tokens")
		if err := p.store.DeleteRefreshFamily(context.WithoutCancel(r.Context()), g.family); err != nil {
			serverError(w, err)
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_grant", invalid)
		return
	}
	// A failed attempt uses the code up as well.
	g.used = true

	verifier := form.Get("code_verifier")
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	if form.Get("client_id") != g.clientID || form.Get("redirect_uri") != g.redirectURI ||
		!verifierPattern.MatchString(verifier) ||
		subtle.ConstantTimeCompare([]byte(challenge), []byte(g.challenge)) != 1 {
		writeError(w, http.StatusBadRequest, "invalid_grant", invalid)
		return
	}

	refreshToken := ""
	if g.offline {
		refreshToken = randomToken()
		if err := p.store.AddRefreshToken(r.Context(), p.refreshRecord(refreshToken, g.family)); err != nil {
			serverError(w, err)
			return
		}
	}
	p.writeTokens(w, g.nonce, refreshToken)
}

func (p *Provider) refresh(w http.ResponseWriter, r *http.Request, old string) {
	next := randomToken()
	err := p.store.RotateRefreshToken(r.Context(), hashToken(old), p.refreshRecord(next, ""))
	if errors.Is(err, domain.ErrTokenReused) {
		log.Warn("refresh token was used twice; revoked its sign-in")
	}
	if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrTokenReused) {
		writeError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is invalid, expired or already used")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	p.writeTokens(w, "", next)
}

func (p *Provider) refreshRecord(token, family string) domain.LocalRefreshToken {
	return domain.LocalRefreshToken{Hash: hashToken(token), Family: family, ExpiresAt: p.now().Add(refreshTTL)}
}

func (p *Provider) writeTokens(w http.ResponseWriter, nonce, refreshToken string) {
	idToken, err := p.sign(nonce)
	if err != nil {
		serverError(w, err)
		return
	}
	accessToken, err := p.sign("")
	if err != nil {
		serverError(w, err)
		return
	}
	granted := scopes
	if refreshToken == "" {
		granted = slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == scopeOffline })
	}
	writeJSON(w, http.StatusOK, struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token,omitempty"`
		Scope        string `json:"scope"`
	}{accessToken, "Bearer", int(tokenTTL.Seconds()), idToken, refreshToken, strings.Join(granted, " ")})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body) //nolint:errcheck // client went away
}

func writeError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func serverError(w http.ResponseWriter, err error) {
	log.Error("local sign-in failed", "err", err)
	writeError(w, http.StatusInternalServerError, "server_error", "internal error")
}

// randomToken returns 256 random bits.
func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
